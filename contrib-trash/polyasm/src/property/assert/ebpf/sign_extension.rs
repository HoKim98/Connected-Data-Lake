use core::polyasm::ebpf::execute_with;

use super::*;

/// Scalar and memory operations from `progs/verifier_movsx.c:13`.
const _: () = {
    #[inline(never)]
    fn mov32sx_s8() -> u64 {
        let mut r0 = u64::from(0xff23_u32);
        r0 = u64::from(i32::from(low8(r0).cast_signed()).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn mov32sx_s16() -> u64 {
        let mut r0 = u64::from(0xff23_u32);
        r0 = u64::from(i32::from(low16(r0).cast_signed()).cast_unsigned());
        r0
    }

    #[inline(never)]
    fn mov64sx_s8() -> u64 {
        let mut r0: u64 = 0x1fe;
        r0 = i64::from(low8(r0).cast_signed()).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn mov64sx_s16() -> u64 {
        let mut r0: u64 = 0xf0f23;
        r0 = i64::from(low16(r0).cast_signed()).cast_unsigned();
        r0
    }

    #[inline(never)]
    fn mov64sx_s32() -> u64 {
        let mut r0 = i64::from(0xfffffffe_u32.cast_signed()).cast_unsigned();
        r0 = i64::from(low32(r0).cast_signed()).cast_unsigned();
        r0 >>= 1;
        r0
    }

    holds!(
        mov32sx_s8,
        mov32sx_s16,
        mov64sx_s8,
        mov64sx_s16,
        mov64sx_s32     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_movsx.c:74`.
const _: () = {
    #[inline(never)]
    fn mov32sx_s8_range(random: u32) -> u64 {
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
    fn mov32sx_s16_range(random: u32) -> u64 {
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
    fn mov32sx_s16_range_2() -> u64 {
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
    fn mov64sx_s8_range(random: u32) -> u64 {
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
    fn mov64sx_s16_range(random: u32) -> u64 {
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
    fn mov64sx_s32_range(random: u32) -> u64 {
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
        mov32sx_s16_range,
        mov32sx_s16_range_2,
        mov64sx_s8_range,
        mov64sx_s16_range,
        mov64sx_s32_range     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_movsx.c:227`.
const _: () = {
    #[inline(never)]
    fn mov64sx_s32_varoff_1(slot: u8) -> u64 {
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
        mov64sx_s32_varoff_1     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_movsx.c:245`.
const _: () = {
    #[inline(never)]
    fn mov64sx_s32_varoff_2(random: u64) -> u64 {
        const PROGRAM: [u64; 8] = [
            0x0000_0000_0000_03bf,
            0x0000_000f_0000_0357,
            0x0000_0000_0008_37bc,
            0x0000_0010_0002_0776,
            0x0000_0000_0000_00b4,
            0x0000_0000_0000_0095,
            0x0000_0001_0000_0ab7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 8, 0>(&PROGRAM, random, &[])
    }

    #[inline(never)]
    fn mov64sx_s32_varoff_3(random: u64) -> u64 {
        const PROGRAM: [u64; 9] = [
            0x0000_0000_0000_03bf,
            0x0000_000f_0000_0357,
            0x0000_0080_0000_0347,
            0x0000_0000_0008_37bc,
            0xffff_fffb_0002_0776,
            0x0000_0000_0000_00b4,
            0x0000_0000_0000_0095,
            0x0000_0001_0000_0ab7,
            0x0000_0000_0000_0095,
        ];
        execute_with::<0, 9, 0>(&PROGRAM, random, &[])
    }

    holds!(
        mov64sx_s32_varoff_2,
        mov64sx_s32_varoff_3     => [LinuxSafe, XDP]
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
    fn mov64sx_s8_range_check(random: u64) -> u64 {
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
    fn mov32sx_s8_range_check(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        r0 = u64::from(low32(r0) & 0x1);
        r0 = u64::from(low32(r0).wrapping_add(0xfe));
        r0 = u64::from(i32::from(low8(r0).cast_signed()).cast_unsigned());
        if low32(r0) < 0xfffffffe {
            return r0;
        }
        0
    }

    holds!(mov64sx_s8_range_check, mov32sx_s8_range_check      => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/verifier_movsx.c:344` and `progs/verifier_ldsx.c:437`,
/// `dummy_test` ("cpuv4 is not supported by compiler or jit, use a dummy
/// test"): the program a compiler without the cpuv4 instructions builds in
/// place of each file, returning 0. `__success`: the kernel loads it.
const _: () = {
    #[inline(never)]
    fn dummy_test() -> u64 {
        0
    }

    holds!(dummy_test      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_ldsx.c:20`.
const _: () = {
    #[inline(never)]
    fn ldsx_s8() -> u64 {
        let r1: u64 = 0x3fe;
        let slot = r1;
        i64::from(low8(slot).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn ldsx_s16() -> u64 {
        let r1: u64 = 0x3fffe;
        let slot = r1;
        i64::from(low16(slot).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn ldsx_s32() -> u64 {
        let r1 = i64::from(0xfffffffe_u32.cast_signed()).cast_unsigned();
        let slot = r1;
        let mut r0 = i64::from(low32(slot).cast_signed()).cast_unsigned();
        r0 >>= 1;
        r0
    }

    holds!(
        ldsx_s8,
        ldsx_s16,
        ldsx_s32     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_ldsx.c:72`.
const _: () = {
    #[inline(never)]
    fn ldsx_s8_range_priv(random: u64) -> u64 {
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
    fn ldsx_s16_range(random: u64) -> u64 {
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
    fn ldsx_s32_range(random: u64) -> u64 {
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
        ldsx_s32_range     => [LinuxSafe, XDP]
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
    fn rdonly_map_prog(done1: &mut i32, ret1: &mut i32) -> u64 {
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

    holds!(rdonly_map_prog, map_val_prog      => [LinuxSafe, XDP]);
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
    fn _tc(context: &mut [u64; 24], set_mark: &mut i64) -> u64 {
        let skb = core::ptr::from_mut(context).cast::<u8>();
        let old_mark = load32(skb, 8);
        store32(skb, 8, 0xf6fe);
        let r1 = i64::from(low8(load8(skb, 8)).cast_signed()).cast_unsigned();
        *set_mark = r1.cast_signed();
        store32(skb, 8, old_mark);
        0
    }

    holds!(_tc      => [LinuxSafe, XDP]);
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

    holds!(ldxsb_positive, ldxsh, ldxsw      => [EBPF]);
};

/// Scalar and memory operations from `lib/test_bpf.c:5231`.
const _: () = {
    #[inline(never)]
    fn alu_movsx_bpf_b() -> u64 {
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
    fn alu_movsx_bpf_h() -> u64 {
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
        alu_movsx_bpf_h     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:5264`.
const _: () = {
    #[inline(never)]
    fn alu64_movsx_bpf_b() -> u64 {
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
    fn alu64_movsx_bpf_h() -> u64 {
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
    fn alu64_movsx_bpf_w() -> u64 {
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
        alu64_movsx_bpf_w     => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:8628`.
const _: () = {
    #[inline(never)]
    fn bpf_ldx_memsx_bpf_b() -> u64 {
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
    fn bpf_ldx_memsx_bpf_h() -> u64 {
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
    fn bpf_ldx_memsx_bpf_w() -> u64 {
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
        bpf_ldx_memsx_bpf_w     => [EBPF, LinuxSafe, XDP]
    );
};
