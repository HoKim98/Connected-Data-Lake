//! Sign extension: the values the `movsx` move (`r0 = (s8)r0`,
//! `w0 = (s16)w0`) and the `ldsx` load (`r0 = *(s8 *)(r10 - 8)`) answer,
//! the signed ranges the kernel tracks through them, and the frame pointer
//! a sign extension turns into a number.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_movsx.c`: `mov32sx_s8`, `mov32sx_s16`, `mov64sx_s8`,
//!   `mov64sx_s16`, `mov64sx_s32`, `mov32sx_s8_range`, `mov32sx_s16_range`,
//!   `mov32sx_s16_range_2`, `mov64sx_s8_range`, `mov64sx_s16_range`,
//!   `mov64sx_s32_range`, `mov64sx_s16_r10`, `mov64sx_s32_varoff_1`,
//!   `mov64sx_s32_varoff_2`, `mov64sx_s32_varoff_3`, `mov64sx_s8_range_check`,
//!   `mov32sx_s8_range_check` and the `dummy_test` of compilers without the
//!   cpuv4 instructions.
//! - `progs/verifier_ldsx.c`, the frame programs: `ldsx_s8`, `ldsx_s16`,
//!   `ldsx_s32`, `ldsx_s8_range_priv`, `ldsx_s16_range`, `ldsx_s32_range` and
//!   the `dummy_test` of compilers without the cpuv4 instructions.
//! - `progs/test_ldsx_insn.c`, with the verdicts `prog_tests/test_ldsx_insn.c`
//!   states on `test_ldsx_insn__load` for each program it switches on:
//!   `rdonly_map_prog`, `map_val_prog`, `test_ptr_struct_arg`, `_getsockopt`,
//!   `_tc`.
//!
//! The family gathers, below `3rd/ubpf/tests`, the sign-extending loads of
//! the uBPF suite: `ldxsb-positive.data`, `ldxsh.data`, `ldxsw.data`.
//!
//! The family gathers, below the kernel tree, the `INTERNAL` programs of
//! `tests[]` of `lib/test_bpf.c` that extend a sign (`ALU_MOVSX`,
//! `ALU64_MOVSX`, `LDX_MEMSX`), each under its description in snake case, with
//! the reading the module doc of the eBPF checks gives these programs.

use super::*;

/// `progs/verifier_movsx.c:13` to `:61`, the five constant moves ("MOV32SX,
/// S8", "MOV32SX, S16", "MOV64SX, S8", "MOV64SX, S16", "MOV64SX, S32"):
/// each sign-extends one constant, and `mov64sx_s32` shifts the extended
/// `-2` right by one. `__success __success_unpriv` with `__retval(0x23)`,
/// `__retval(0xFFFFff23)`, `__retval(-2)`, `__retval(0xf23)` and
/// `__retval(-1)`: the kernel loads each program for both loaders.
///
/// The unprivileged loader reads as `mov32sx_s8_unprivileged`,
/// `mov32sx_s16_unprivileged`, `mov64sx_s8_unprivileged`,
/// `mov64sx_s16_unprivileged` and `mov64sx_s32_unprivileged`: the kernel loads
/// the programs for it.
const _: () = {
    #[inline(never)]
    fn mov32sx_s8(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = u64::from(0xff23_u32);
        r0 = u64::from(i32::from(low8(r0).cast_signed()).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn mov32sx_s8_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0 = u64::from(0xff23_u32);
        r0 = u64::from(i32::from(low8(r0).cast_signed()).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn mov32sx_s16(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = u64::from(0xff23_u32);
        r0 = u64::from(i32::from(low16(r0).cast_signed()).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn mov32sx_s16_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0 = u64::from(0xff23_u32);
        r0 = u64::from(i32::from(low16(r0).cast_signed()).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn mov64sx_s8(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0x1fe;
        r0 = i64::from(low8(r0).cast_signed()).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn mov64sx_s8_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0x1fe;
        r0 = i64::from(low8(r0).cast_signed()).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn mov64sx_s16(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0xf0f23;
        r0 = i64::from(low16(r0).cast_signed()).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn mov64sx_s16_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0xf0f23;
        r0 = i64::from(low16(r0).cast_signed()).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn mov64sx_s32(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0 = i64::from(0xfffffffe_u32.cast_signed()).cast_unsigned();
        r0 = i64::from(low32(r0).cast_signed()).cast_unsigned();
        r0 >>= 1;
        r0
    }

    #[inline(never)]
    fn mov64sx_s32_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0 = i64::from(0xfffffffe_u32.cast_signed()).cast_unsigned();
        r0 = i64::from(low32(r0).cast_signed()).cast_unsigned();
        r0 >>= 1;
        r0
    }

    holds!(
        mov32sx_s8,
        mov32sx_s8_unprivileged,
        mov32sx_s16,
        mov32sx_s16_unprivileged,
        mov64sx_s8,
        mov64sx_s8_unprivileged,
        mov64sx_s16,
        mov64sx_s16_unprivileged,
        mov64sx_s32,
        mov64sx_s32_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_movsx.c:74` to `:183`, the range programs ("MOV32SX, S8,
/// range_check", "MOV32SX, S16, range_check", "MOV32SX, S16, range_check
/// 2", "MOV64SX, S8, range_check", "MOV64SX, S16, range_check", "MOV64SX,
/// S32, range_check"): a random number sign-extended from 8, 16 or 32 bits
/// stays inside the signed range of that width, and `mov32sx_s16_range_2`
/// shifts the extended `0xffffffff` of `w2 = (s16)w1` right by one.
/// `__success __success_unpriv __retval(1)`: the kernel loads each program
/// for both loaders.
///
/// The unprivileged loader reads as `mov32sx_s8_range_unprivileged`,
/// `mov32sx_s16_range_unprivileged`, `mov32sx_s16_range_2_unprivileged`,
/// `mov64sx_s8_range_unprivileged`, `mov64sx_s16_range_unprivileged` and
/// `mov64sx_s32_range_unprivileged`: the kernel loads the programs for it.
const _: () = {
    #[inline(never)]
    fn mov32sx_s8_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        let r0 = u64::from(random);
        let r1 = u64::from(i32::from(low8(r0).cast_signed()).cast_unsigned());
        if low32(r1).cast_signed() > 0x7f {
            return 2;
        }
        if low32(r1).cast_signed() < -0x80 {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn mov32sx_s8_range_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        unprivileged();
        let r0 = u64::from(random);
        let r1 = u64::from(i32::from(low8(r0).cast_signed()).cast_unsigned());
        if low32(r1).cast_signed() > 0x7f {
            return 2;
        }
        if low32(r1).cast_signed() < -0x80 {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn mov32sx_s16_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        let r0 = u64::from(random);
        let r1 = u64::from(i32::from(low16(r0).cast_signed()).cast_unsigned());
        if low32(r1).cast_signed() > 0x7fff {
            return 2;
        }
        if low32(r1).cast_signed() < -0x80ff {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn mov32sx_s16_range_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        unprivileged();
        let r0 = u64::from(random);
        let r1 = u64::from(i32::from(low16(r0).cast_signed()).cast_unsigned());
        if low32(r1).cast_signed() > 0x7fff {
            return 2;
        }
        if low32(r1).cast_signed() < -0x80ff {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn mov32sx_s16_range_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1: u64 = 65535;
        let mut r2 =
            u64::from(i32::from(low16(r1).cast_signed()).cast_unsigned());
        r2 >>= 1;
        if r2 != 0x7fffFFFF {
            return 0;
        }
        1
    }

    #[inline(never)]
    fn mov32sx_s16_range_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r1: u64 = 65535;
        let mut r2 =
            u64::from(i32::from(low16(r1).cast_signed()).cast_unsigned());
        r2 >>= 1;
        if r2 != 0x7fffFFFF {
            return 0;
        }
        1
    }

    #[inline(never)]
    fn mov64sx_s8_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        let r0 = u64::from(random);
        let r1 = i64::from(low8(r0).cast_signed()).cast_unsigned();
        if r1.cast_signed() > 0x7f {
            return 2;
        }
        if r1.cast_signed() < -0x80 {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn mov64sx_s8_range_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        unprivileged();
        let r0 = u64::from(random);
        let r1 = i64::from(low8(r0).cast_signed()).cast_unsigned();
        if r1.cast_signed() > 0x7f {
            return 2;
        }
        if r1.cast_signed() < -0x80 {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn mov64sx_s16_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        let r0 = u64::from(random);
        let r1 = i64::from(low16(r0).cast_signed()).cast_unsigned();
        if r1.cast_signed() > 0x7fff {
            return 2;
        }
        if r1.cast_signed() < -0x8000 {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn mov64sx_s16_range_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        unprivileged();
        let r0 = u64::from(random);
        let r1 = i64::from(low16(r0).cast_signed()).cast_unsigned();
        if r1.cast_signed() > 0x7fff {
            return 2;
        }
        if r1.cast_signed() < -0x8000 {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn mov64sx_s32_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        let r0 = u64::from(random);
        let r1 = i64::from(low32(r0).cast_signed()).cast_unsigned();
        if r1.cast_signed() > 0x7fffffff {
            return 2;
        }
        if r1.cast_signed() < -0x80000000 {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn mov64sx_s32_range_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        unprivileged();
        let r0 = u64::from(random);
        let r1 = i64::from(low32(r0).cast_signed()).cast_unsigned();
        if r1.cast_signed() > 0x7fffffff {
            return 2;
        }
        if r1.cast_signed() < -0x80000000 {
            return 2;
        }
        1
    }

    holds!(
        mov32sx_s8_range,
        mov32sx_s8_range_unprivileged,
        mov32sx_s16_range,
        mov32sx_s16_range_unprivileged,
        mov32sx_s16_range_2,
        mov32sx_s16_range_2_unprivileged,
        mov64sx_s8_range,
        mov64sx_s8_range_unprivileged,
        mov64sx_s16_range,
        mov64sx_s16_range_unprivileged,
        mov64sx_s32_range,
        mov64sx_s32_range_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_movsx.c:205`, `mov64sx_s16_r10` ("MOV64SX, S16, R10 Sign
/// Extension"): `r1 = (s16)r10` turns the frame pointer into a number, and
/// `bpf_trace_printk` takes that number as its format string.
/// `__failure __msg("R1 type=scalar expected=fp, pkt, pkt_meta, map_key,
/// map_value, mem, ringbuf_mem, buf, trusted_ptr_")`, `__failure_unpriv
/// __msg_unpriv("R10 sign-extension part of pointer")`: the kernel ends the
/// load for both loaders.
///
/// The unprivileged loader reads as `mov64sx_s16_r10_unprivileged`: the kernel
/// ends the load for it.
const _: () = {
    #[inline(never)]
    fn mov64sx_s16_r10(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr_range().end;
        let mut r1: u64 = 553656332;
        frame[..4].copy_from_slice(&low32(r1).to_le_bytes());
        r1 = i64::from(low16(address(r10)).cast_signed()).cast_unsigned();
        r1 = r1.wrapping_add_signed(-8);
        let r2: u64 = 3;
        let _ = r2 <= r1;
        bpf_trace_printk(
            core::ptr::with_exposed_provenance(offset(r1)),
            u64::from(low32(r2)),
        );
        0
    }

    #[inline(never)]
    fn mov64sx_s16_r10_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr_range().end;
        let mut r1: u64 = 553656332;
        frame[..4].copy_from_slice(&low32(r1).to_le_bytes());
        r1 = i64::from(low16(address(r10)).cast_signed()).cast_unsigned();
        r1 = r1.wrapping_add_signed(-8);
        let r2: u64 = 3;
        let _ = r2 <= r1;
        bpf_trace_printk(
            core::ptr::with_exposed_provenance(offset(r1)),
            u64::from(low32(r2)),
        );
        0
    }

    breaks!(mov64sx_s16_r10, mov64sx_s16_r10_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_movsx.c:227`, `mov64sx_s32_varoff_1` ("MOV32SX, S8,
/// var_off u32_max"): the frame byte at `r10 - 387`, sign-extended into
/// `w7`, reaches `0xffffff80` and above, so the backward jump on
/// `w7 >= 0x2533823b` repeats the same state. `__failure __msg("infinite
/// loop detected")`, `__failure_unpriv __msg_unpriv("back-edge from insn 2
/// to 0")`: the kernel ends the load for both loaders.
///
/// The unprivileged loader reads as `mov64sx_s32_varoff_1_unprivileged`: the
/// kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn mov64sx_s32_varoff_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        slot: u8,
    ) -> u64 {
        loop {
            let r3 = u64::from(slot);
            let r7 =
                u64::from(i32::from(low8(r3).cast_signed()).cast_unsigned());
            if low32(r7) < 0x2533823b {
                break;
            }
        }
        u64::from(0_u32)
    }

    #[inline(never)]
    fn mov64sx_s32_varoff_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        slot: u8,
    ) -> u64 {
        unprivileged();
        loop {
            let r3 = u64::from(slot);
            let r7 =
                u64::from(i32::from(low8(r3).cast_signed()).cast_unsigned());
            if low32(r7) < 0x2533823b {
                break;
            }
        }
        u64::from(0_u32)
    }

    breaks!(
        mov64sx_s32_varoff_1,
        mov64sx_s32_varoff_1_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_movsx.c:245` and `:273`, `mov64sx_s32_varoff_2` and
/// `mov64sx_s32_varoff_3` ("MOV32SX, S8, var_off not u32_max, positive
/// after s8 extension", "... negative after s8 extension"): `r3 & 0xf` and
/// `(r3 & 0xf) | 0x80`, sign-extended from 8 bits, stay below 16 and below
/// -5, so the write of the frame pointer stands on a dead path.
/// `__success __retval(0) __success_unpriv` (the unprivileged form
/// translates to `w0 = 0; exit; nospec; goto pc-1`): the kernel loads both
/// programs for both loaders.
///
/// The unprivileged loader reads as `mov64sx_s32_varoff_2_unprivileged` and
/// `mov64sx_s32_varoff_3_unprivileged`: the kernel loads both programs for it.
const _: () = {
    #[inline(never)]
    fn mov64sx_s32_varoff_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r3 = random;
        r3 &= 0xf;
        let r7 = u64::from(i32::from(low8(r3).cast_signed()).cast_unsigned());
        if low32(r7).cast_signed() >= 16 {
            return ended();
        }
        u64::from(0_u32)
    }

    #[inline(never)]
    fn mov64sx_s32_varoff_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let mut r3 = random;
        r3 &= 0xf;
        let r7 = u64::from(i32::from(low8(r3).cast_signed()).cast_unsigned());
        if low32(r7).cast_signed() >= 16 {
            return ended();
        }
        u64::from(0_u32)
    }

    #[inline(never)]
    fn mov64sx_s32_varoff_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r3 = random;
        r3 &= 0xf;
        r3 |= 0x80;
        let r7 = u64::from(i32::from(low8(r3).cast_signed()).cast_unsigned());
        if low32(r7).cast_signed() >= -5 {
            return ended();
        }
        u64::from(0_u32)
    }

    #[inline(never)]
    fn mov64sx_s32_varoff_3_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let mut r3 = random;
        r3 &= 0xf;
        r3 |= 0x80;
        let r7 = u64::from(i32::from(low8(r3).cast_signed()).cast_unsigned());
        if low32(r7).cast_signed() >= -5 {
            return ended();
        }
        u64::from(0_u32)
    }

    holds!(
        mov64sx_s32_varoff_2,
        mov64sx_s32_varoff_2_unprivileged,
        mov64sx_s32_varoff_3,
        mov64sx_s32_varoff_3_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_movsx.c:302` and `:322`, `mov64sx_s8_range_check` and
/// `mov32sx_s8_range_check` ("MOV64SX, S8, unsigned range_check", "MOV32SX,
/// S8, unsigned range_check"): `(r0 & 0x1) + 0xfe`, sign-extended from 8
/// bits, answers `-2` or `-1`, whose unsigned reading stays at or above
/// `0xfffffffffffffffe` (and `0xfffffffe` for the `w` form).
/// `__success __retval(0)`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn mov64sx_s8_range_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        r0 &= 0x1;
        r0 = r0.wrapping_add(0xfe);
        r0 = i64::from(low8(r0).cast_signed()).cast_unsigned();
        if r0 < 0xfffffffffffffffe {
            return r0;
        }
        0
    }

    #[inline(never)]
    fn mov32sx_s8_range_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        let mut r0 = u64::from(random);
        r0 = u64::from(low32(r0) & 0x1);
        r0 = u64::from(low32(r0).wrapping_add(0xfe));
        r0 = u64::from(i32::from(low8(r0).cast_signed()).cast_unsigned());
        if low32(r0) < 0xfffffffe {
            return r0;
        }
        0
    }

    holds!(mov64sx_s8_range_check, mov32sx_s8_range_check => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/verifier_movsx.c:344` and `progs/verifier_ldsx.c:437`,
/// `dummy_test` ("cpuv4 is not supported by compiler or jit, use a dummy
/// test"): the program a compiler without the cpuv4 instructions builds in
/// place of each file, returning 0. `__success`: the kernel loads it.
const _: () = {
    #[inline(never)]
    fn dummy_test(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        0
    }

    holds!(dummy_test => [LinuxSafe, XDP]);
};

/// `progs/verifier_ldsx.c:20` to `:54`, `ldsx_s8`, `ldsx_s16` and
/// `ldsx_s32` ("LDSX, S8", "LDSX, S16", "LDSX, S32"): a sign-extending load
/// of the low 1, 2 or 4 bytes of the frame slot at `r10 - 8`, and `ldsx_s32`
/// shifts the loaded `-2` right by one. `__success __success_unpriv` with
/// `__retval(-2)`, `__retval(-2)` and `__retval(-1)`: the kernel loads each
/// program for both loaders.
///
/// The unprivileged loader reads as `ldsx_s8_unprivileged`,
/// `ldsx_s16_unprivileged` and `ldsx_s32_unprivileged`: the kernel loads the
/// programs for it.
const _: () = {
    #[inline(never)]
    fn ldsx_s8(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r1: u64 = 0x3fe;
        let slot = r1;
        i64::from(low8(slot).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn ldsx_s8_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r1: u64 = 0x3fe;
        let slot = r1;
        i64::from(low8(slot).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn ldsx_s16(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r1: u64 = 0x3fffe;
        let slot = r1;
        i64::from(low16(slot).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn ldsx_s16_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r1: u64 = 0x3fffe;
        let slot = r1;
        i64::from(low16(slot).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn ldsx_s32(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r1 = i64::from(0xfffffffe_u32.cast_signed()).cast_unsigned();
        let slot = r1;
        let mut r0 = i64::from(low32(slot).cast_signed()).cast_unsigned();
        r0 >>= 1;
        r0
    }

    #[inline(never)]
    fn ldsx_s32_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r1 = i64::from(0xfffffffe_u32.cast_signed()).cast_unsigned();
        let slot = r1;
        let mut r0 = i64::from(low32(slot).cast_signed()).cast_unsigned();
        r0 >>= 1;
        r0
    }

    holds!(
        ldsx_s8,
        ldsx_s8_unprivileged,
        ldsx_s16,
        ldsx_s16_unprivileged,
        ldsx_s32,
        ldsx_s32_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ldsx.c:72` to `:127`, `ldsx_s8_range_priv`,
/// `ldsx_s16_range` and `ldsx_s32_range` ("LDSX, S8 range checking,
/// privileged", "LDSX, S16 range checking", "LDSX, S32 range checking"): a
/// random number spilled to `r10 - 8` and loaded back sign-extended from 1,
/// 2 or 4 bytes stays inside the signed range of that width
/// (`__msg("R1=scalar(smin=smin32=-128,smax=smax32=127)")` at
/// `__log_level(2)` for the first). `__success __retval(1)` for the
/// privileged loader alone on the first, and `__success __success_unpriv
/// __retval(1)` on the other two: the kernel loads each program.
///
/// The unprivileged loader reads as `ldsx_s16_range_unprivileged` and
/// `ldsx_s32_range_unprivileged`: the kernel loads both programs for it.
const _: () = {
    #[inline(never)]
    fn ldsx_s8_range_priv(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let slot = random;
        let r1 = i64::from(low8(slot).cast_signed()).cast_unsigned();
        if r1.cast_signed() > 0x7f {
            return 2;
        }
        if r1.cast_signed() < -0x80 {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn ldsx_s16_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let slot = random;
        let r1 = i64::from(low16(slot).cast_signed()).cast_unsigned();
        if r1.cast_signed() > 0x7fff {
            return 2;
        }
        if r1.cast_signed() < -0x8000 {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn ldsx_s16_range_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let slot = random;
        let r1 = i64::from(low16(slot).cast_signed()).cast_unsigned();
        if r1.cast_signed() > 0x7fff {
            return 2;
        }
        if r1.cast_signed() < -0x8000 {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn ldsx_s32_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let slot = random;
        let r1 = i64::from(low32(slot).cast_signed()).cast_unsigned();
        if r1.cast_signed() > 0x7fffFFFF {
            return 2;
        }
        if r1.cast_signed() < -0x80000000 {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn ldsx_s32_range_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        unprivileged();
        let slot = random;
        let r1 = i64::from(low32(slot).cast_signed()).cast_unsigned();
        if r1.cast_signed() > 0x7fffFFFF {
            return 2;
        }
        if r1.cast_signed() < -0x80000000 {
            return 2;
        }
        1
    }

    holds!(
        ldsx_s8_range_priv,
        ldsx_s16_range,
        ldsx_s16_range_unprivileged,
        ldsx_s32_range,
        ldsx_s32_range_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_ldsx_insn.c:23` and `:37`, `rdonly_map_prog` and
/// `map_val_prog`: each returns 0 where its global `done1` (`done2`) stands
/// set, sets it, and sets `ret1` (`ret2`) to 1 where the `short` global
/// `val1` (`val3`), sign-extended, equals the `int` global `val2` (`val4`),
/// all four holding -1; `val1` and `val2` stand in the frozen `.rodata`,
/// `val3` and `val4` in `.data`. `prog_tests/test_ldsx_insn.c` switches
/// both on and states `ASSERT_OK(err, "test_ldsx_insn__load")`, then
/// `ASSERT_EQ(skel->bss->ret1, 1, "ret1")` and `ASSERT_EQ(skel->bss->ret2,
/// 1, "ret2")`: the kernel loads both programs.
const _: () = {
    const VAL1: i16 = -1;
    const VAL2: i32 = -1;

    #[inline(never)]
    fn rdonly_map_prog(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        done1: &mut i32,
        ret1: &mut i32,
    ) -> u64 {
        if *done1 != 0 {
            return 0;
        }
        *done1 = 1;
        if i32::from(VAL1) == VAL2 {
            *ret1 = 1;
        }
        0
    }

    #[inline(never)]
    fn map_val_prog(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        val3: &i16,
        val4: &i32,
        done2: &mut i32,
        ret2: &mut i32,
    ) -> u64 {
        if *done2 != 0 {
            return 0;
        }
        *done2 = 1;
        if i32::from(*val3) == *val4 {
            *ret2 = 1;
        }
        0
    }

    holds!(rdonly_map_prog, map_val_prog => [LinuxSafe, XDP]);
};

/// `progs/test_ldsx_insn.c:57`, `test_ptr_struct_arg`: the `fentry` program
/// of `bpf_testmod_test_arg_ptr_to_struct` stores `p->a`, the `int` field 0
/// of `struct bpf_testmod_struct_arg_1` that the BTF pointer `p` reaches,
/// sign-extended into the `long long` global `int_member`, the sign-extending
/// probe load of a BTF pointer, and returns 0. `prog_tests/test_ldsx_insn.c`
/// states `ASSERT_OK(err, "test_ldsx_insn__load")` and
/// `ASSERT_EQ(skel->bss->int_member, -1, "int_member")`: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    fn test_ptr_struct_arg(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        int_member: &mut i64,
    ) -> u64 {
        let p = kernel_pointer::<kernel::BpfTestmodStructArg1>(load64(
            core::ptr::from_ref(context).cast(),
            0,
        ));
        let a: i32 = btf_member(p, field!(BpfTestmodStructArg1, a));
        *int_member = i64::from(a);
        0
    }

    holds!(test_ptr_struct_arg => [LinuxSafe, XDP]);
};

/// `progs/test_ldsx_insn.c:67`, `_getsockopt`: the `cgroup/getsockopt`
/// program keeps `optlen` (32) and `retval` (36) of `struct bpf_sockopt`,
/// stores -1 into both, loads both sign-extended into the `long long`
/// globals `set_optlen` and `set_retval`, writes the kept values back and
/// returns 0. `prog_tests/test_ldsx_insn.c` states `ASSERT_OK(err,
/// "test_ldsx_insn__load")`, then `ASSERT_EQ(skel->bss->set_optlen, -1,
/// "optlen")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn _getsockopt(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
        set_optlen: &mut i64,
        set_retval: &mut i64,
    ) -> u64 {
        let ctx = core::ptr::from_mut(context).cast::<u8>();
        let old_optlen = load32(ctx, 32);
        let old_retval = load32(ctx, 36);
        store32(ctx, 32, i64::from(-1_i32).cast_unsigned());
        store32(ctx, 36, i64::from(-1_i32).cast_unsigned());
        *set_optlen = i64::from(low32(load32(ctx, 32)).cast_signed());
        *set_retval = i64::from(low32(load32(ctx, 36)).cast_signed());
        store32(ctx, 32, old_optlen);
        store32(ctx, 36, old_retval);
        0
    }

    holds!(_getsockopt => [LinuxSafe, XDP]);
};

/// `progs/test_ldsx_insn.c:90`, `_tc`: the `tc` program keeps `mark` (8) of
/// `struct __sk_buff`, stores `0xf6fe` into it, loads its low byte
/// sign-extended (`r1 = *(s8 *)(ctx + offsetof(struct __sk_buff, mark))`, the
/// narrow load the little-endian kernel admits at the start of the field)
/// into the `long long` global `set_mark`, writes the kept `mark` back and
/// returns 0. `prog_tests/test_ldsx_insn.c` states `ASSERT_OK(err,
/// "test_ldsx_insn__load")` and `ASSERT_EQ(skel->bss->set_mark, -2,
/// "set_mark")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn _tc(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        set_mark: &mut i64,
    ) -> u64 {
        let skb = core::ptr::from_mut(context).cast::<u8>();
        let old_mark = load32(skb, 8);
        store32(skb, 8, 0xf6fe);
        let r1 = i64::from(low8(load8(skb, 8)).cast_signed()).cast_unsigned();
        *set_mark = r1.cast_signed();
        store32(skb, 8, old_mark);
        0
    }

    holds!(_tc => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/ldxsb-positive.data`, `ldxsh.data` and `ldxsw.data`:
/// `ldxsb %r0, [%r1+2]` over the 5 bytes `aa bb 7f cc dd`, `ldxsh %r0,
/// [%r1+2]` over the 6 bytes `aa bb 01 80 cc dd` and `ldxsw %r0, [%r1+2]`
/// over the 8 bytes `aa bb 01 00 00 80 cc dd` of `-- mem`, each widening the
/// signed narrow value (`-- result 0x7f`, `0xffffffffffff8001`,
/// `0xffffffff80000001`): uBPF loads the three programs.
const _: () = {
    #[inline(never)]
    fn ldxsb_positive(mem: &[u8; 5]) -> u64 {
        let r1 = mem.as_ptr();
        i64::from(low8(load8(r1, 2)).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn ldxsh(mem: &[u8; 6]) -> u64 {
        let r1 = mem.as_ptr();
        i64::from(low16(load16(r1, 2)).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn ldxsw(mem: &[u8; 8]) -> u64 {
        let r1 = mem.as_ptr();
        i64::from(low32(load32(r1, 2)).cast_signed()).cast_unsigned()
    }

    holds!(ldxsb_positive, ldxsh, ldxsw => [EBPF]);
};

/// `lib/test_bpf.c:5231` to `:5247`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_MOVSX`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5231`, "ALU_MOVSX | BPF_B" (`{ { 0, 1 } }`): the kernel and uBPF load
///   it.
/// - `:5247`, "ALU_MOVSX | BPF_H" (`{ { 0, 1 } }`): the kernel and uBPF load
///   it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_movsx_bpf_b(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r2: u64 = 0xffffffef;
        let r3: u64 = 0xdeadbeefdeadbeef;
        let r1 = u64::from(i32::from(low8(r3).cast_signed()).cast_unsigned());
        'insn8: {
            if r2 == r1 {
                break 'insn8;
            }
            let r0 = u64::from(2_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn alu_movsx_bpf_h(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r2: u64 = 0xffffbeef;
        let r3: u64 = 0xdeadbeefdeadbeef;
        let r1 = u64::from(i32::from(low16(r3).cast_signed()).cast_unsigned());
        'insn8: {
            if r2 == r1 {
                break 'insn8;
            }
            let r0 = u64::from(2_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        alu_movsx_bpf_b,
        alu_movsx_bpf_h,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:5264` to `:5296`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU64_MOVSX`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:5264`, "ALU64_MOVSX | BPF_B" (`{ { 0, 1 } }`): the kernel and uBPF load
///   it.
/// - `:5280`, "ALU64_MOVSX | BPF_H" (`{ { 0, 1 } }`): the kernel and uBPF load
///   it.
/// - `:5296`, "ALU64_MOVSX | BPF_W" (`{ { 0, 1 } }`): the kernel and uBPF load
///   it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu64_movsx_bpf_b(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r2: u64 = 0xffffffffffffffef;
        let r3: u64 = 0xdeadbeefdeadbeef;
        let r1 = i64::from(low8(r3).cast_signed()).cast_unsigned();
        'insn8: {
            if r2 == r1 {
                break 'insn8;
            }
            let r0 = u64::from(2_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn alu64_movsx_bpf_h(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r2: u64 = 0xffffffffffffbeef;
        let r3: u64 = 0xdeadbeefdeadbeef;
        let r1 = i64::from(low16(r3).cast_signed()).cast_unsigned();
        'insn8: {
            if r2 == r1 {
                break 'insn8;
            }
            let r0 = u64::from(2_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    #[inline(never)]
    fn alu64_movsx_bpf_w(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r2: u64 = 0xffffffffdeadbeef;
        let r3: u64 = 0xdeadbeefdeadbeef;
        let r1 = i64::from(low32(r3).cast_signed()).cast_unsigned();
        'insn8: {
            if r2 == r1 {
                break 'insn8;
            }
            let r0 = u64::from(2_u32);
            return r0;
        }
        let r0 = u64::from(1_u32);
        r0
    }

    holds!(
        alu64_movsx_bpf_b,
        alu64_movsx_bpf_h,
        alu64_movsx_bpf_w,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:8628` to `:8668`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `BPF_LDX_MEMSX`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:8628`, "BPF_LDX_MEMSX | BPF_B" (`{ { 0, 0 } }`): the kernel and uBPF
///   load it.
/// - `:8648`, "BPF_LDX_MEMSX | BPF_H" (`{ { 0, 0 } }`): the kernel and uBPF
///   load it.
/// - `:8668`, "BPF_LDX_MEMSX | BPF_W" (`{ { 0, 0 } }`): the kernel and uBPF
///   load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bpf_ldx_memsx_bpf_b(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0xdead0000000000f0;
        let r2: u64 = 0xfffffffffffffff0;
        store64(r10, -8, r1);
        let mut r0 =
            i64::from(low8(load8(r10, -8)).cast_signed()).cast_unsigned();
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_memsx_bpf_h(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0xdead00000000f123;
        let r2: u64 = 0xfffffffffffff123;
        store64(r10, -8, r1);
        let mut r0 =
            i64::from(low16(load16(r10, -8)).cast_signed()).cast_unsigned();
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    #[inline(never)]
    fn bpf_ldx_memsx_bpf_w(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0xdeadbeef;
        let r2: u64 = 0xffffffffdeadbeef;
        store64(r10, -8, r1);
        let mut r0 =
            i64::from(low32(load32(r10, -8)).cast_signed()).cast_unsigned();
        'insn8: {
            if r0 != r2 {
                break 'insn8;
            }
            r0 = 0;
        }
        r0
    }

    holds!(
        bpf_ldx_memsx_bpf_b,
        bpf_ldx_memsx_bpf_h,
        bpf_ldx_memsx_bpf_w,
        => [EBPF, LinuxSafe, XDP]
    );
};
