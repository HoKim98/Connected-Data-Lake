use core::polyasm::ebpf::{execute, instruction};

use super::*;

/// Scalar and memory operations from `verifier/ld_imm64.c:1`.
const _: () = {
    #[inline(never)]
    fn test1_ld_imm64() -> u64 {
        const PROGRAM: [u64; 11] = [
            instruction(0x15, 1, 0, 1, 0),
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x18, 0, 0, 0, 1),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x18, 0, 0, 0, 1),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0xb7, 0, 0, 0, 2),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn test2_ld_imm64() -> u64 {
        const PROGRAM: [u64; 10] = [
            instruction(0x15, 1, 0, 1, 0),
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x18, 0, 0, 0, 1),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x18, 0, 0, 0, 1),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    breaks!(
        test1_ld_imm64,
        test2_ld_imm64     => [LinuxSafe, XDP]
    );
};

/// `verifier/ld_imm64.c:30` to `:52`, "test3 ld_imm64" and "test4 ld_imm64":
/// a raw `BPF_LD | BPF_IMM | BPF_DW` whose second half is the first half of
/// the next `ld_imm64` (test3) or the final `exit` (test4) leaves the load
/// short of its zero-opcode second half. `.errstr = "invalid bpf_ld_imm64
/// insn"`, `.result = REJECT`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn test3_ld_imm64() -> u64 {
        const PROGRAM: [u64; 11] = [
            instruction(0x15, 1, 0, 1, 0),
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x18, 0, 0, 0, 1),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x18, 0, 0, 0, 1),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn test4_ld_imm64() -> u64 {
        const PROGRAM: [u64; 2] =
            [instruction(0x18, 0, 0, 0, 0), instruction(0x95, 0, 0, 0, 0)];
        execute(&PROGRAM)
    }

    breaks!(test3_ld_imm64, test4_ld_imm64      => [LinuxSafe, XDP]);
};

/// `verifier/ld_imm64.c:53` and `:62`, "test6 ld_imm64" and "test7
/// ld_imm64": a raw `ld_imm64` into `r0` whose halves carry the immediates
/// 0 and 0 (test6), or 1 and 1 (test7, `r0 = 0x100000001`, whose low 32
/// bits return 1). `.result = ACCEPT` and `.retval = 1` for test7: the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn test6_ld_imm64() -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn test6_ld_imm64_instructions() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0_u64);
        result
    }

    #[inline(never)]
    fn test7_ld_imm64() -> u64 {
        let r0: u64 = 0x1_0000_0001;
        r0
    }

    #[inline(never)]
    fn test7_ld_imm64_instructions() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 1),
            instruction(0x00, 0, 0, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0x1_0000_0001_u64);
        result
    }

    holds!(test6_ld_imm64, test7_ld_imm64      => [LinuxSafe, XDP]);
    holds!(test6_ld_imm64_instructions, test7_ld_imm64_instructions => [LinuxSafe, XDP]);
};

/// `verifier/ld_imm64.c:72`, "test8 ld_imm64": the first half carries
/// `off = 1`. `.errstr = "uses reserved fields"` (`BPF_LD_IMM64 uses
/// reserved fields`), `.result = REJECT`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn test8_ld_imm64() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 1, 1),
            instruction(0x00, 0, 0, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    holds!(test8_ld_imm64 => [EBPF]);
    breaks!(test8_ld_imm64      => [LinuxSafe, XDP]);
};

/// `verifier/ld_imm64.c:82` to `:111`, "test9 ld_imm64", "test10 ld_imm64"
/// and "test11 ld_imm64": the second half carries `off = 1`, `dst_reg = 1`
/// or `src_reg = 1`, where the kernel takes a zero code, registers and
/// offset. `.errstr = "invalid bpf_ld_imm64 insn"`, `.result = REJECT`: the
/// kernel ends each load.
const _: () = {
    #[inline(never)]
    fn test9_ld_imm64() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 1),
            instruction(0x00, 0, 0, 1, 1),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn test10_ld_imm64() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 1),
            instruction(0x00, 1, 0, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn test11_ld_imm64() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 1),
            instruction(0x00, 0, 1, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    breaks!(
        test9_ld_imm64,
        test10_ld_imm64,
        test11_ld_imm64     => [LinuxSafe, XDP]
    );
};

/// `verifier/ld_imm64.c:123`, "test13 ld_imm64": `r1 = 0`, then an
/// `ld_imm64` with `src_reg = 1` whose second half carries `src_reg = 1`.
/// The second-slot source field determines rejection at the encoding check.
/// `.errstr = "invalid bpf_ld_imm64 insn"`, `.result = REJECT`: the kernel
/// ends the load.
const _: () = {
    #[inline(never)]
    fn test13_ld_imm64() -> u64 {
        const PROGRAM: [u64; 4] = [
            instruction(0xb7, 1, 0, 0, 0),
            instruction(0x18, 0, 1, 0, 1),
            instruction(0x00, 0, 1, 0, 1),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    breaks!(test13_ld_imm64      => [LinuxSafe, XDP]);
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
    fn ld_dw_xor_semi_random_64_bit_imms_test_1() -> u64 {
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
    fn ld_dw_xor_semi_random_64_bit_imms_test_2() -> u64 {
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
    fn ld_dw_xor_semi_random_64_bit_imms_test_3() -> u64 {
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
    fn ld_dw_xor_semi_random_64_bit_imms_test_4() -> u64 {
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
    fn ld_dw_xor_semi_random_64_bit_imms_test_5() -> u64 {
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
        ld_dw_xor_semi_random_64_bit_imms_test_5     => [LinuxSafe, XDP]
    );
};

/// `verifier/jit.c:47`, "jit: mov32 for ldimm64, 1": `r1 =
/// 0xfeffffffffffffff ll`, `r1 >>= 32` and `r2 = 0xfeffffff ll` compare
/// equal, so the program skips `r0 = 1` and returns 2. `.result = ACCEPT`,
/// `.retval = 2`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jit_mov32_for_ldimm64_1() -> u64 {
        let mut r0: u64 = 2;
        let mut r1: u64 = 0xfeffffffffffffff;
        r1 >>= 32;
        let r2: u64 = 0xfeffffff;
        if r1 != r2 {
            r0 = 1;
        }
        r0
    }

    holds!(jit_mov32_for_ldimm64_1      => [LinuxSafe, XDP]);
};

/// `verifier/jit.c:61`, "jit: mov32 for ldimm64, 2": `r1 = 0x1ffffffff ll`
/// and `r2 = 0xffffffff ll` differ in bit 32, so the program reaches `r0 =
/// 2`. `.result = ACCEPT`, `.retval = 2`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn jit_mov32_for_ldimm64_2() -> u64 {
        let mut r0: u64 = 1;
        let r1: u64 = 0x1ffffffff;
        let r2: u64 = 0xffffffff;
        if r1 != r2 {
            r0 = 2;
        }
        r0
    }

    holds!(jit_mov32_for_ldimm64_2      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_call_large_imm.c:34`.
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
    fn call_large_imm_test(call_happened: &mut i32) -> u64 {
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

    holds!(call_large_imm_test      => [LinuxSafe, XDP]);
};

const _: () = {
    #[inline(never)]
    fn bpf_gen_imm_prog_2() -> u64 {
        let r0: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_3() -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_4() -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_5() -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        let _r3: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_6() -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        let _r3: u64 = 0;
        let _r4: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_7() -> u64 {
        let r0: u64 = 0;
        let _r1: u64 = 0;
        let _r2: u64 = 0;
        let _r3: u64 = 0;
        let _r4: u64 = 0;
        let _r5: u64 = 0;
        r0
    }

    #[inline(never)]
    fn bpf_gen_imm_prog_8() -> u64 {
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
    fn bpf_gen_imm_prog_9() -> u64 {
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
    fn bpf_gen_imm_prog_10() -> u64 {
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
    fn bpf_gen_imm_prog_11() -> u64 {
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
    fn bpf_gen_imm_prog_4096() -> u64 {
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
        bpf_gen_imm_prog_4096     => [LinuxSafe, XDP]
    );
};

/// Raw LDDW streams from `3rd/ubpf/tests/errors/err-incomplete-lddw.data`,
/// `err-incomplete-lddw2.data`, `err-lddw-invalid-src.data` and the six
/// `err-lddw-second-half-invalid*.data` inputs.
///
/// The two incomplete inputs have identical low immediate `0x55667788`
/// followed by `EXIT` in place of the continuation. The source-field
/// input keeps destination `1`, source `1`, low immediate `0x55667788`
/// and its two-slot length. The six malformed continuations set destination,
/// source and offset fields individually or in their original combinations.
/// EBPF requirements cover all nine streams; LinuxSafe and XDP cover the
/// two incomplete streams and the six malformed continuations.
const _: () = {
    #[inline(never)]
    fn err_incomplete_lddw() -> u64 {
        const PROGRAM: [u64; 2] = [
            instruction(0x18, 0, 0, 0, 0x55667788),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_incomplete_lddw_kernel() -> u64 {
        const PROGRAM: [u64; 2] = [
            instruction(0x18, 0, 0, 0, 0x55667788),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_incomplete_lddw2() -> u64 {
        const PROGRAM: [u64; 2] = [
            instruction(0x18, 0, 0, 0, 0x55667788),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_incomplete_lddw2_kernel() -> u64 {
        const PROGRAM: [u64; 2] = [
            instruction(0x18, 0, 0, 0, 0x55667788),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_lddw_invalid_src() -> u64 {
        const PROGRAM: [u64; 2] = [
            instruction(0x18, 1, 1, 0, 0x55667788),
            instruction(0x00, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 1, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_kernel() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 1, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_all() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 1, 1, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_all_kernel() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 1, 1, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_dst_offset() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 1, 0, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_dst_offset_kernel() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 1, 0, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_offset() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 0, 0, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_offset_kernel() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 0, 0, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_src() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_src_kernel() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_src_offset() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 0, 1, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_lddw_second_half_invalid_src_offset_kernel() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0x18, 0, 0, 0, 0),
            instruction(0x00, 0, 1, 1, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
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
        err_lddw_second_half_invalid_src_offset     => [EBPF]
    );
    breaks!(
        err_incomplete_lddw_kernel,
        err_incomplete_lddw2_kernel,
        err_lddw_second_half_invalid_kernel,
        err_lddw_second_half_invalid_all_kernel,
        err_lddw_second_half_invalid_dst_offset_kernel,
        err_lddw_second_half_invalid_offset_kernel,
        err_lddw_second_half_invalid_src_kernel,
        err_lddw_second_half_invalid_src_offset_kernel     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:4536`.
const _: () = {
    #[inline(never)]
    fn ld_imm64() -> u64 {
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

    holds!(ld_imm64      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:4990`.
const _: () = {
    #[inline(never)]
    fn load_64_bit_immediate() -> u64 {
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

    holds!(load_64_bit_immediate      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:13294`.
const _: () = {
    #[inline(never)]
    fn ld_imm64_all_immediate_value_magnitudes() -> u64 {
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

    holds!(ld_imm64_all_immediate_value_magnitudes      => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:13302`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro bytes($($line:literal $name:ident: $base1:literal, $mask1:literal, $base2:literal, $mask2:literal;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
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

        holds!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    bytes! {
        13302 ld_imm64_checker_byte_patterns: 0, 0xff, 0xff, 0xff;
        13310 ld_imm64_random_positive_and_zero_byte_patterns: 1, 0x81, 0, 0xff;
        13318 ld_imm64_random_negative_and_zero_byte_patterns: 0x80, 0x80, 0, 0xff;
        13326 ld_imm64_random_positive_and_negative_byte_patterns: 1, 0x81, 0x80, 0x80;
    }
};
