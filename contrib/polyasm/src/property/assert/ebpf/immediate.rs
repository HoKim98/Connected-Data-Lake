//! Immediates: the 64-bit immediate load (`BPF_LD | BPF_IMM | BPF_DW`) and
//! the encoding rules of its two halves, the values it carries into a
//! register, the long runs of loads the kernel walks up to its instruction
//! limit, and the call whose 32-bit immediate spans a long distance.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `verifier/ld_imm64.c`: "test1 ld_imm64" to "test4 ld_imm64", "test6
//!   ld_imm64" to "test13 ld_imm64", "test14 ld_imm64: reject 2nd imm != 0".
//! - `verifier/ld_dw.c`: "ld_dw: xor semi-random 64 bit imms, test 1" to
//!   "ld_dw: xor semi-random 64 bit imms, test 5".
//! - `verifier/jit.c`: "jit: mov32 for ldimm64, 1", "jit: mov32 for ldimm64,
//!   2".
//! - `progs/verifier_call_large_imm.c`: `call_large_imm_test` with its local
//!   functions `padding_subprog` and `target_subprog`.
//! - `test_tag.c`, the runner of the program tags, with the verdict it states
//!   through `assert(fd_prog > 0)` on each program it generates:
//!   `bpf_gen_imm_prog_2` to `bpf_gen_imm_prog_11` and `bpf_gen_imm_prog_4096`,
//!   `bpf_gen_map_prog_3` to `bpf_gen_map_prog_22`, `bpf_gen_map_prog_4095` and
//!   `bpf_gen_map_prog_4096`, the lengths that cover every length the runner
//!   loads.
//!
//! The family gathers, below `3rd/ubpf/tests/errors`, the 64-bit immediate
//! loads of the uBPF suite: `err-incomplete-lddw.data`,
//! `err-incomplete-lddw2.data`, `err-lddw-invalid-src.data`,
//! `err-lddw-second-half-invalid.data`,
//! `err-lddw-second-half-invalid-all.data`,
//! `err-lddw-second-half-invalid-dst-offset.data`,
//! `err-lddw-second-half-invalid-offset.data`,
//! `err-lddw-second-half-invalid-src.data` and
//! `err-lddw-second-half-invalid-src-offset.data`.
//!
//! A program of the suite the kernel judges too reads twice, as the module
//! doc of the eBPF checks states: the uBPF reading under the name of the
//! program carries the eBPF verdict, and the kernel reading under the same
//! name plus `_kernel` opens with the `struct __sk_buff` of
//! `BPF_PROG_TYPE_SOCKET_FILTER`, holds the same instructions and carries the
//! Kernel Safe and Express Data Path verdicts.
//!
//! The family gathers, below the kernel tree, the `INTERNAL` programs of
//! `tests[]` of `lib/test_bpf.c` that load a 64-bit immediate ("load 64-bit
//! immediate", "LD IMM64"), each under its description in snake case, with the
//! reading the module doc of the eBPF checks gives these programs, and the
//! five programs its `.fill_helper` functions write for the 64-bit immediate
//! load: every immediate magnitude (`bpf_fill_ld_imm64_magn`) and the four
//! byte patterns of `__bpf_fill_ld_imm64_bytes`.

use super::*;

/// `verifier/ld_imm64.c:1` and `:16`, "test1 ld_imm64" and "test2
/// ld_imm64": `if r1 == 0 goto +1` lands on the second half of the first
/// `r0 = 0 ll`. `.errstr = "jump into the middle of ldimm64 insn 1"`,
/// `.errstr_unpriv` the same, `.result = REJECT`: the kernel ends the load
/// for both loaders in `check_cfg`, before it walks a single path.
///
/// The unprivileged loader reads as `test1_ld_imm64_unprivileged` and
/// `test2_ld_imm64_unprivileged`: the kernel ends both loads for it.
const _: () = {
    #[inline(never)]
    fn test1_ld_imm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn test1_ld_imm64_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    #[inline(never)]
    fn test2_ld_imm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn test2_ld_imm64_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    breaks!(
        test1_ld_imm64,
        test1_ld_imm64_unprivileged,
        test2_ld_imm64,
        test2_ld_imm64_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ld_imm64.c:30` to `:52`, "test3 ld_imm64" and "test4 ld_imm64":
/// a raw `BPF_LD | BPF_IMM | BPF_DW` whose second half is the first half of
/// the next `ld_imm64` (test3) or the final `exit` (test4) leaves the load
/// short of its zero-opcode second half. `.errstr = "invalid bpf_ld_imm64
/// insn"`, `.result = REJECT`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn test3_ld_imm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn test4_ld_imm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    breaks!(test3_ld_imm64, test4_ld_imm64 => [LinuxSafe, XDP]);
};

/// `verifier/ld_imm64.c:53` and `:62`, "test6 ld_imm64" and "test7
/// ld_imm64": a raw `ld_imm64` into `r0` whose halves carry the immediates
/// 0 and 0 (test6), or 1 and 1 (test7, `r0 = 0x100000001`, whose low 32
/// bits return 1). `.result = ACCEPT` and `.retval = 1` for test7: the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn test6_ld_imm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn test7_ld_imm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let r0: u64 = 0x1_0000_0001;
        r0
    }

    holds!(test6_ld_imm64, test7_ld_imm64 => [LinuxSafe, XDP]);
};

/// `verifier/ld_imm64.c:72`, "test8 ld_imm64": the first half carries
/// `off = 1`. `.errstr = "uses reserved fields"` (`BPF_LD_IMM64 uses
/// reserved fields`), `.result = REJECT`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn test8_ld_imm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    breaks!(test8_ld_imm64 => [LinuxSafe, XDP]);
};

/// `verifier/ld_imm64.c:82` to `:111`, "test9 ld_imm64", "test10 ld_imm64"
/// and "test11 ld_imm64": the second half carries `off = 1`, `dst_reg = 1`
/// or `src_reg = 1`, where the kernel takes a zero code, registers and
/// offset. `.errstr = "invalid bpf_ld_imm64 insn"`, `.result = REJECT`: the
/// kernel ends each load.
const _: () = {
    #[inline(never)]
    fn test9_ld_imm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn test10_ld_imm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn test11_ld_imm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        ended()
    }

    breaks!(
        test9_ld_imm64,
        test10_ld_imm64,
        test11_ld_imm64,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ld_imm64.c:112`, "test12 ld_imm64": `r1 = 0`, then an
/// `ld_imm64` with `src_reg = 1` (`BPF_PSEUDO_MAP_FD`) and file descriptor
/// 0, which names no map. `.errstr = "not pointing to valid bpf_map"` (`fd
/// 0 is not pointing to valid bpf_map`), `.result = REJECT`: the kernel ends
/// the load.
const _: () = {
    #[inline(never)]
    fn test12_ld_imm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let _r1: u64 = 0;
        ended()
    }

    breaks!(test12_ld_imm64 => [LinuxSafe, XDP]);
};

/// `verifier/ld_imm64.c:123`, "test13 ld_imm64": `r1 = 0`, then an
/// `ld_imm64` with `src_reg = 1` whose second half carries `src_reg = 1`.
/// `.errstr = "invalid bpf_ld_imm64 insn"`, `.result = REJECT`: the kernel
/// ends the load.
const _: () = {
    #[inline(never)]
    fn test13_ld_imm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let _r1: u64 = 0;
        ended()
    }

    breaks!(test13_ld_imm64 => [LinuxSafe, XDP]);
};

/// `verifier/ld_imm64.c:134`, "test14 ld_imm64: reject 2nd imm != 0": `r0 =
/// 0`, then `r1 = map ll` (`BPF_PSEUDO_MAP_FD`, the 48-byte map `map_hash_48b`
/// of `.fixup_map_hash_48b`) whose second half carries the immediate
/// `0xfefefe`, the offset of a `BPF_PSEUDO_MAP_VALUE` load that a
/// `BPF_PSEUDO_MAP_FD` load leaves at zero. `.errstr = "unrecognized
/// bpf_ld_imm64 insn"`, `.result = REJECT`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn test14_ld_imm64_reject_2nd_imm_0(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    breaks!(test14_ld_imm64_reject_2nd_imm_0 => [LinuxSafe, XDP]);
};

/// `verifier/ld_dw.c:1` to `:45`, "ld_dw: xor semi-random 64 bit imms, test
/// 1" to "test 5": `bpf_fill_rand_ld_dw` writes `w0 = 0`, then one `r1 =
/// imm ll` and one `r0 ^= r1` per 3 instructions until the program reaches
/// the length the `.retval` field states (4090, 2047, 511, 5 and `1000000 -
/// 6`, so 1363, 682, 170, 2 and 333331 copies), then `r1 = r0`, `r1 >>= 32`,
/// `r0 ^= r1` and `exit`. The fifth program walks 999998 instructions, two
/// short of the 1000000 the kernel walks at most
/// (`BPF_COMPLEXITY_LIMIT_INSNS`). `.prog_type = BPF_PROG_TYPE_SCHED_CLS`,
/// `.result = ACCEPT`: the kernel loads each program.
///
/// Each immediate reads as `0x000000ff00000000`, the first pattern of
/// `bpf_semi_rand_get` with its random byte at zero.
const _: () = {
    #[inline(never)]
    fn ld_dw_xor_semi_random_64_bit_imms_test_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut r0 = u64::from(0_u32);
        let mut r1: u64;
        rept!([1 1 0 0 1 0 1 0 1 0 1]
            r1 = 0x000000ff00000000;
            r0 ^= r1;
        );
        r1 = r0;
        r1 >>= 32;
        r0 ^= r1;
        r0
    }

    #[inline(never)]
    fn ld_dw_xor_semi_random_64_bit_imms_test_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut r0 = u64::from(0_u32);
        let mut r1: u64;
        rept!([0 1 0 1 0 1 0 1 0 1]
            r1 = 0x000000ff00000000;
            r0 ^= r1;
        );
        r1 = r0;
        r1 >>= 32;
        r0 ^= r1;
        r0
    }

    #[inline(never)]
    fn ld_dw_xor_semi_random_64_bit_imms_test_3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut r0 = u64::from(0_u32);
        let mut r1: u64;
        rept!([0 1 0 1 0 1 0 1]
            r1 = 0x000000ff00000000;
            r0 ^= r1;
        );
        r1 = r0;
        r1 >>= 32;
        r0 ^= r1;
        r0
    }

    #[inline(never)]
    fn ld_dw_xor_semi_random_64_bit_imms_test_4(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut r0 = u64::from(0_u32);
        let mut r1: u64;
        rept!([0 1]
            r1 = 0x000000ff00000000;
            r0 ^= r1;
        );
        r1 = r0;
        r1 >>= 32;
        r0 ^= r1;
        r0
    }

    #[inline(never)]
    fn ld_dw_xor_semi_random_64_bit_imms_test_5(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut r0 = u64::from(0_u32);
        let mut r1: u64;
        rept!([1 1 0 0 1 0 0 0 0 1 1 0 1 0 0 0 1 0 1]
            r1 = 0x000000ff00000000;
            r0 ^= r1;
        );
        r1 = r0;
        r1 >>= 32;
        r0 ^= r1;
        r0
    }

    holds!(
        ld_dw_xor_semi_random_64_bit_imms_test_1,
        ld_dw_xor_semi_random_64_bit_imms_test_2,
        ld_dw_xor_semi_random_64_bit_imms_test_3,
        ld_dw_xor_semi_random_64_bit_imms_test_4,
        ld_dw_xor_semi_random_64_bit_imms_test_5,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/jit.c:47`, "jit: mov32 for ldimm64, 1": `r1 =
/// 0xfeffffffffffffff ll`, `r1 >>= 32` and `r2 = 0xfeffffff ll` compare
/// equal, so the program skips `r0 = 1` and returns 2. `.result = ACCEPT`,
/// `.retval = 2`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jit_mov32_for_ldimm64_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 2;
        let mut r1: u64 = 0xfeffffffffffffff;
        r1 >>= 32;
        let r2: u64 = 0xfeffffff;
        if r1 != r2 {
            r0 = 1;
        }
        r0
    }

    holds!(jit_mov32_for_ldimm64_1 => [LinuxSafe, XDP]);
};

/// `verifier/jit.c:61`, "jit: mov32 for ldimm64, 2": `r1 = 0x1ffffffff ll`
/// and `r2 = 0xffffffff ll` differ in bit 32, so the program reaches `r0 =
/// 2`. `.result = ACCEPT`, `.retval = 2`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jit_mov32_for_ldimm64_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 1;
        let r1: u64 = 0x1ffffffff;
        let r2: u64 = 0xffffffff;
        if r1 != r2 {
            r0 = 2;
        }
        r0
    }

    holds!(jit_mov32_for_ldimm64_2 => [LinuxSafe, XDP]);
};

/// `progs/verifier_call_large_imm.c:34`, `call_large_imm_test`: 32768 `r0
/// += 0` (`.rept 32768`) stand before the call of `padding_subprog`, whose
/// 32765 `r0 += 0` (`.rept 32765`) push `target_subprog` past 32767
/// instructions from the call that reaches it, the distance a 16-bit
/// offset holds and the 32-bit call immediate spans. The global
/// `call_happened` turns a call that lands on the first instructions into
/// the return value `-1`. `SEC("syscall") __success __retval(3)`: the kernel
/// loads the program.
const _: () = {
    #[inline(never)]
    fn padding_subprog() {
        let mut r0: u64 = 0;
        rept!([1 0 1 1 1 1 1 1 1 1 1 1 1 1 1]
            r0 = r0.wrapping_add(0);
        );
        let _ = r0;
    }

    #[inline(never)]
    fn target_subprog() -> i32 {
        let magic_ret: i32 = 3;
        magic_ret
    }

    #[inline(never)]
    fn call_large_imm_test(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        call_happened: &mut i32,
    ) -> u64 {
        sleepable();
        let mut r0: u64 = 0;
        rept!([0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1]
            r0 = r0.wrapping_add(0);
        );
        let _ = r0;
        if *call_happened == 1 {
            let flag: i32 = -1;
            return i64::from(flag).cast_unsigned();
        }
        *call_happened = 1;
        padding_subprog();
        i64::from(target_subprog()).cast_unsigned()
    }

    holds!(call_large_imm_test => [LinuxSafe, XDP]);
};

/// `test_tag.c:27` to `:63` and `:178` to `:214`, the runner of the program
/// tags: five rounds of `do_test`, each loading through `bpf_try_load_prog`
/// one `sched_cls` program per length from 2 to `BPF_MAXINSNS` (4096)
/// instructions that `bpf_gen_imm_prog` fills (`BPF_ALU64_IMM(BPF_MOV, i %
/// BPF_REG_10, rand())` for each instruction but the last, `exit` last) and
/// one per length from 3 to 4096 that `bpf_gen_map_prog` fills (a
/// `BPF_LD_MAP_FD(j++ % BPF_REG_10, fd_map)` of the hash map `fd_map` per
/// two instructions, the last pair of an even length overwritten by
/// `BPF_ALU64_IMM(BPF_MOV, i % BPF_REG_10, 42)`, `i` the length, and `exit`).
/// Each body takes the name of its filler and its length. A `rand()`
/// immediate reads as 0, the answer with its random bits at zero, and `map`
/// as the `BPF_F_NO_PREALLOC` hash map `fd_map` (4-byte keys and values, one
/// entry) the instructions load; each move binds the register it
/// writes, the last write of `r0` the one `exit` returns. The programs of
/// one filler differ in the length of their run alone once the run reaches
/// every register the generator writes (`r0` to `r9`, 11 instructions for
/// `bpf_gen_imm_prog` and 22 for `bpf_gen_map_prog`), so the block carries
/// every length up to that point and the longest lengths, 4096 and, for the
/// map filler, 4095, a run of 10 moves repeated through [`rept`] standing
/// for the cycle of the registers; these lengths cover the rest. The runner
/// states `assert(fd_prog > 0)` on each load: the kernel loads every
/// program, the map pointer in `r0` included, which the privileged loader
/// returns (`allow_ptr_leaks`).
const _: () = {
    static FD_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 1, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn bpf_gen_imm_prog_2(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_3(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_4(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_5(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        let _r3: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_6(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        let _r3: u64 = 0;
        let _r4: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_7(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        let _r3: u64 = 0;
        let _r4: u64 = 0;
        let _r5: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_8(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        let _r3: u64 = 0;
        let _r4: u64 = 0;
        let _r5: u64 = 0;
        let _r6: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_9(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        let _r3: u64 = 0;
        let _r4: u64 = 0;
        let _r5: u64 = 0;
        let _r6: u64 = 0;
        let _r7: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_10(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        let _r3: u64 = 0;
        let _r4: u64 = 0;
        let _r5: u64 = 0;
        let _r6: u64 = 0;
        let _r7: u64 = 0;
        let _r8: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_11(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        let _r3: u64 = 0;
        let _r4: u64 = 0;
        let _r5: u64 = 0;
        let _r6: u64 = 0;
        let _r7: u64 = 0;
        let _r8: u64 = 0;
        let _r9: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_4096(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        rept!([1 0 0 1 1 0 0 1 1]
            let _r0: u64 = 0;
            let _r1: u64 = 0;
            let _r2: u64 = 0;
            let _r3: u64 = 0;
            let _r4: u64 = 0;
            let _r5: u64 = 0;
            let _r6: u64 = 0;
            let _r7: u64 = 0;
            let _r8: u64 = 0;
            let _r9: u64 = 0;
        );
        let r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        let _r3: u64 = 0;
        let _r4: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_3(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_4(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r4: u64 = 42;
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_5(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_6(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r6: u64 = 42;
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_7(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_8(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r8: u64 = 42;
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_9(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_10(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let _r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let r0: u64 = 42;
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_11(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_12(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        let _r2: u64 = 42;
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_13(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        let _r5: u64 = address(map);
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_14(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        let _r5: u64 = address(map);
        let _r4: u64 = 42;
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_15(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        let _r5: u64 = address(map);
        let _r6: u64 = address(map);
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_16(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        let _r5: u64 = address(map);
        let _r6: u64 = address(map);
        let _r6: u64 = 42;
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_17(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        let _r5: u64 = address(map);
        let _r6: u64 = address(map);
        let _r7: u64 = address(map);
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_18(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        let _r5: u64 = address(map);
        let _r6: u64 = address(map);
        let _r7: u64 = address(map);
        let _r8: u64 = 42;
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_19(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        let _r5: u64 = address(map);
        let _r6: u64 = address(map);
        let _r7: u64 = address(map);
        let _r8: u64 = address(map);
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_20(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let _r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        let _r5: u64 = address(map);
        let _r6: u64 = address(map);
        let _r7: u64 = address(map);
        let _r8: u64 = address(map);
        let r0: u64 = 42;
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_21(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        let _r5: u64 = address(map);
        let _r6: u64 = address(map);
        let _r7: u64 = address(map);
        let _r8: u64 = address(map);
        let _r9: u64 = address(map);
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_22(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map = &raw const FD_MAP;
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        let _r5: u64 = address(map);
        let _r6: u64 = address(map);
        let _r7: u64 = address(map);
        let _r8: u64 = address(map);
        let _r9: u64 = address(map);
        let _r2: u64 = 42;
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_4095(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let map = &raw const FD_MAP;
        rept!([0 0 1 1 0 0 1 1]
            let _r0: u64 = address(map);
            let _r1: u64 = address(map);
            let _r2: u64 = address(map);
            let _r3: u64 = address(map);
            let _r4: u64 = address(map);
            let _r5: u64 = address(map);
            let _r6: u64 = address(map);
            let _r7: u64 = address(map);
            let _r8: u64 = address(map);
            let _r9: u64 = address(map);
        );
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        let _r5: u64 = address(map);
        let _r6: u64 = address(map);
        r0
    }

    #[inline(never)]
    fn bpf_gen_map_prog_4096(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let map = &raw const FD_MAP;
        rept!([0 0 1 1 0 0 1 1]
            let _r0: u64 = address(map);
            let _r1: u64 = address(map);
            let _r2: u64 = address(map);
            let _r3: u64 = address(map);
            let _r4: u64 = address(map);
            let _r5: u64 = address(map);
            let _r6: u64 = address(map);
            let _r7: u64 = address(map);
            let _r8: u64 = address(map);
            let _r9: u64 = address(map);
        );
        let r0: u64 = address(map);
        let _r1: u64 = address(map);
        let _r2: u64 = address(map);
        let _r3: u64 = address(map);
        let _r4: u64 = address(map);
        let _r5: u64 = address(map);
        let _r6: u64 = address(map);
        let _r6: u64 = 42;
        r0
    }

    holds!(
        bpf_gen_imm_prog_2,
        bpf_gen_imm_prog_3,
        bpf_gen_imm_prog_4,
        bpf_gen_imm_prog_5,
        bpf_gen_imm_prog_6,
        bpf_gen_imm_prog_7,
        bpf_gen_imm_prog_8,
        bpf_gen_imm_prog_9,
        bpf_gen_imm_prog_10,
        bpf_gen_imm_prog_11,
        bpf_gen_imm_prog_4096,
        => [LinuxSafe, XDP]
    );
    pending!(
        bpf_gen_map_prog_3,
        bpf_gen_map_prog_4,
        bpf_gen_map_prog_5,
        bpf_gen_map_prog_6,
        bpf_gen_map_prog_7,
        bpf_gen_map_prog_8,
        bpf_gen_map_prog_9,
        bpf_gen_map_prog_10,
        bpf_gen_map_prog_11,
        bpf_gen_map_prog_12,
        bpf_gen_map_prog_13,
        bpf_gen_map_prog_14,
        bpf_gen_map_prog_15,
        bpf_gen_map_prog_16,
        bpf_gen_map_prog_17,
        bpf_gen_map_prog_18,
        bpf_gen_map_prog_19,
        bpf_gen_map_prog_20,
        bpf_gen_map_prog_21,
        bpf_gen_map_prog_22,
        bpf_gen_map_prog_4095,
        bpf_gen_map_prog_4096,
        => [LinuxSafe, XDP]
    );
};

/// `3rd/ubpf/tests/errors/err-incomplete-lddw.data` and
/// `err-incomplete-lddw2.data` (both `0x5566778800000018`, then `exit`
/// `0x0000000000000095`), `err-lddw-invalid-src.data` (`0x5566778800001118`,
/// `src` 1, then `0x0000000000000000`) and the six
/// `err-lddw-second-half-invalid*.data` (`lddw` `0x0000000000000018`, then a
/// second half `0x0000000000000100` with `dst` 1, `0x0000000000011100` with
/// `dst` 1, `src` 1 and `offset` 1, `0x0000000000010100` with `dst` 1 and
/// `offset` 1, `0x0000000000010000` with `offset` 1, `0x0000000000001000`
/// with `src` 1, `0x0000000000011000` with `src` 1 and `offset` 1, each
/// before `exit`). uBPF `validate` ends each load (`-- error Failed to load
/// code: incomplete lddw at PC 0` twice, `invalid source register for LDDW at
/// PC 0`, and `invalid lddw second half at PC 1` six times). The kernel ends
/// the same forms (`invalid bpf_ld_imm64 insn`, `verifier/ld_imm64.c`, "test4
/// ld_imm64" for a first half without its second half, "test9 ld_imm64",
/// "test10 ld_imm64" and "test11 ld_imm64" for an `offset`, a `dst` or a
/// `src` in the second half, and `not pointing to valid bpf_map`, "test12
/// ld_imm64", for the `src` 1 of `BPF_PSEUDO_MAP_FD`): both checkers end the
/// nine loads.
const _: () = {
    #[inline(never)]
    fn err_incomplete_lddw() -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_incomplete_lddw_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_incomplete_lddw2() -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_incomplete_lddw2_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_invalid_src() -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_invalid_src_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid() -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_all() -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_all_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_dst_offset() -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_dst_offset_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_offset() -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_offset_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_src() -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_src_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_src_offset() -> u64 {
        ended()
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_src_offset_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    breaks!(
        err_incomplete_lddw,
        err_incomplete_lddw2,
        err_lddw_invalid_src,
        err_lddw_second_half_invalid,
        err_lddw_second_half_invalid_all,
        err_lddw_second_half_invalid_dst_offset,
        err_lddw_second_half_invalid_offset,
        err_lddw_second_half_invalid_src,
        err_lddw_second_half_invalid_src_offset,
        => [EBPF]
    );
    breaks!(
        err_incomplete_lddw_kernel,
        err_incomplete_lddw2_kernel,
        err_lddw_invalid_src_kernel,
        err_lddw_second_half_invalid_kernel,
        err_lddw_second_half_invalid_all_kernel,
        err_lddw_second_half_invalid_dst_offset_kernel,
        err_lddw_second_half_invalid_offset_kernel,
        err_lddw_second_half_invalid_src_kernel,
        err_lddw_second_half_invalid_src_offset_kernel,
        => [LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:4536`, the `INTERNAL` program of `tests[]` whose description
/// opens with `LD`, which `test_bpf` loads through `bpf_prog_select_runtime`
/// with `bpf_check` uncalled:
///
/// - `:4536`, "LD IMM64" (`{ { 0, 65278 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn ld_imm64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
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

    holds!(ld_imm64 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:4990`, the `INTERNAL` program of `tests[]` whose description
/// opens with `load`, which `test_bpf` loads through `bpf_prog_select_runtime`
/// with `bpf_check` uncalled:
///
/// - `:4990`, "load 64-bit immediate" (`{ { 0, 1 } }`): the kernel and uBPF
///   load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn load_64_bit_immediate(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1: u64 = 0x567800001234;
        let r2 = r1;
        let r3 = r2;
        let r2 = r2 >> 32;
        let r3 = r3 << 32;
        let r3 = r3 >> 32;
        let r0: u64 = 0;
        if r2 != 22136 {
            return r0;
        }
        if r3 != 4660 {
            return r0;
        }
        let r0: u64 = 0x1ffffffff;
        let r0 = r0 >> 32;
        r0
    }

    holds!(load_64_bit_immediate => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:13294`, the `INTERNAL` program of `tests[]` "LD_IMM64: all
/// immediate value magnitudes" (`{ { 0, 1 } }`, `FLAG_NO_DATA`) that
/// `bpf_fill_ld_imm64_magn` writes, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled: `r0 = 0`, then for
/// each bit 0 to 62, each adjustment -32 to 31 and both signs, `imm = sign *
/// ((1 << bit) + adj)`, `r1 = imm ll`, the reference `w2 = imm`, `w3 =
/// (u32)(imm >> 32)`, `r3 <<= 32`, `r2 |= r3`, and `if r1 == r2 goto +1;
/// exit`; then `r0 = 1; exit`, 64515 instructions, the huge body of the
/// block.
///
/// `bpf_check` walks the instructions as constants for a socket filter of the
/// privileged loader, and uBPF `validate` admits the 64515 instructions, below
/// its 65536: the kernel and uBPF load the program.
const _: () = {
    #[inline(never)]
    fn ld_imm64_all_immediate_value_magnitudes(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        let mut bit = 0_u32;
        while bit <= 62 {
            let mut adj: i64 = -32;
            while adj < 32 {
                let mut sign: i64 = -1;
                while sign <= 1 {
                    let imm = sign.wrapping_mul(
                        1_i64.wrapping_shl(bit).wrapping_add(adj),
                    );
                    let r1 = imm.cast_unsigned();
                    let r2 = u64::from(low32(imm.cast_unsigned()));
                    let r3 = u64::from(low32((imm >> 32).cast_unsigned()));
                    let r3 = r3 << 32;
                    let r2 = r2 | r3;
                    if r1 != r2 {
                        return r0;
                    }
                    sign = sign.wrapping_add(2);
                }
                adj = adj.wrapping_add(1);
            }
            bit = bit.wrapping_add(1);
        }
        let r0: u64 = 1;
        r0
    }

    holds!(ld_imm64_all_immediate_value_magnitudes => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:13302` to `:13326`, the `INTERNAL` programs of `tests[]`
/// that `__bpf_fill_ld_imm64_bytes(self, base1, mask1, base2, mask2)` writes
/// (`{ { 0, 1 } }`, `FLAG_NO_DATA`), which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled: `r0 = 0`, then for
/// each pattern 0 to 255 the immediate the helper builds from eight bytes,
/// `(base1 & mask1) | (rand & ~mask1)` where the pattern holds the bit of the
/// byte and `(base2 & mask2) | (rand & ~mask2)` elsewhere, each an `int` the
/// helper ORs into `imm << 8` with its sign, `rand` the LCG `rand * 1664525 +
/// 1013904223` from 1 stepped once per pattern; `r1 = imm ll`, the reference
/// `w2 = imm`, `w3 = (u32)(imm >> 32)`, `r3 <<= 32`, `r2 |= r3`, and `if r1
/// == r2 goto +1; exit`; then `r0 = 1; exit`, 2051 instructions:
///
/// - `:13302`, "LD_IMM64: checker byte patterns" (`0, 0xff, 0xff, 0xff`).
/// - `:13310`, "LD_IMM64: random positive and zero byte patterns" (`1, 0x81, 0,
///   0xff`).
/// - `:13318`, "LD_IMM64: random negative and zero byte patterns" (`0x80, 0x80,
///   0, 0xff`).
/// - `:13326`, "LD_IMM64: random positive and negative byte patterns" (`1,
///   0x81, 0x80, 0x80`).
///
/// `bpf_check` walks the instructions as constants for a socket filter of the
/// privileged loader, and uBPF `validate` admits them: the kernel and uBPF
/// load each program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro bytes($($line:literal $name:ident: $base1:literal, $mask1:literal, $base2:literal, $mask2:literal;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let r0: u64 = 0;
                let mut rand: u32 = 1;
                let mut pattern = 0_u32;
                while pattern < 256 {
                    let mut imm: u64 = 0;
                    let mut index = 0_u32;
                    while index < 8 {
                        let byte = if pattern & 1_u32.wrapping_shl(index) != 0 {
                            ($base1 & $mask1) | (rand & !$mask1)
                        } else {
                            ($base2 & $mask2) | (rand & !$mask2)
                        };
                        imm = (imm << 8) | i64::from(byte.cast_signed()).cast_unsigned();
                        index = index.wrapping_add(1);
                    }
                    rand = rand.wrapping_mul(1664525).wrapping_add(1013904223);
                    let r1 = imm;
                    let r2 = u64::from(low32(imm));
                    let r3 = u64::from(low32(imm >> 32));
                    let r3 = r3 << 32;
                    let r2 = r2 | r3;
                    if r1 != r2 {
                        return r0;
                    }
                    pattern = pattern.wrapping_add(1);
                }
                let r0: u64 = 1;
                r0
            }
        )+

        pending!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    bytes! {
        13302 ld_imm64_checker_byte_patterns: 0, 0xff, 0xff, 0xff;
        13310 ld_imm64_random_positive_and_zero_byte_patterns: 1, 0x81, 0, 0xff;
        13318 ld_imm64_random_negative_and_zero_byte_patterns: 0x80, 0x80, 0, 0xff;
        13326 ld_imm64_random_positive_and_negative_byte_patterns: 1, 0x81, 0x80, 0x80;
    }
};
