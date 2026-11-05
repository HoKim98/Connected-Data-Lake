use core::polyasm::ebpf::{execute, instruction};

use super::*;

/// Scalar and memory operations from `progs/verifier_bswap.c:13`.
const _: () = {
    #[inline(never)]
    fn bswap_16() -> u64 {
        let mut r0: u64 = 0xff23;
        r0 = u64::from(low16(r0).swap_bytes());
        r0
    }

    holds!(bswap_16     => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_bswap.c:25`.
const _: () = {
    #[inline(never)]
    fn bswap_32() -> u64 {
        let mut r0: u64 = 0xff23;
        r0 = u64::from(low32(r0).swap_bytes());
        r0
    }

    holds!(bswap_32     => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_bswap.c:37`.
const _: () = {
    #[inline(never)]
    fn bswap_64() -> u64 {
        let mut r0: u64 = 0xff12ff34ff56ff78;
        r0 = r0.swap_bytes();
        r0
    }

    holds!(bswap_64     => [LinuxSafe, XDP]);
};

/// `progs/verifier_bswap.c:83` to `:96`, the nine `BSWAP_RANGE_TEST`
/// programs: a random number masked with `0x3f00` passes one byte swap, and
/// the kernel tracks the swapped bits (`__msg("r0 = bswap16 r0 {{.*}};
/// R0=scalar({{.*}},var_off=(0x0; 0x3f))")` and its eight siblings), so the
/// comparison with the swapped mask walks the read through the scalar
/// `r1 = 42` as dead. `__success __log_level(2)`: the kernel loads each
/// program.
///
/// On the little-endian kernel `be16`, `be32` and `be64` swap like
/// `bswap16`, `bswap32` and `bswap64`, and `le16`, `le32` and `le64` keep
/// the mask `0x3f00`.
const _: () = {
    #[inline(never)]
    fn bswap16_range(random: u64) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = u64::from(low16(r0).swap_bytes());
        let r2: u64 = 0x3f;
        if r0 > r2 {
            let r1: u64 = 42;
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn bswap32_range(random: u64) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = u64::from(low32(r0).swap_bytes());
        let r2: u64 = 0x3f0000;
        if r0 > r2 {
            let r1: u64 = 42;
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn bswap64_range(random: u64) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = r0.swap_bytes();
        let r2: u64 = 0x3f000000000000;
        if r0 > r2 {
            let r1: u64 = 42;
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn be16_range(random: u64) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = u64::from(low16(r0).swap_bytes());
        let r2: u64 = 0x3f;
        if r0 > r2 {
            let r1: u64 = 42;
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn be32_range(random: u64) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = u64::from(low32(r0).swap_bytes());
        let r2: u64 = 0x3f0000;
        if r0 > r2 {
            let r1: u64 = 42;
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn be64_range(random: u64) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = r0.swap_bytes();
        let r2: u64 = 0x3f000000000000;
        if r0 > r2 {
            let r1: u64 = 42;
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn le16_range(random: u64) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = u64::from(low16(r0));
        let r2: u64 = 0x3f00;
        if r0 > r2 {
            let r1: u64 = 42;
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn le32_range(random: u64) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = u64::from(low32(r0));
        let r2: u64 = 0x3f00;
        if r0 > r2 {
            let r1: u64 = 42;
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    #[inline(never)]
    fn le64_range(random: u64) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        let r2: u64 = 0x3f00;
        if r0 > r2 {
            let r1: u64 = 42;
            return load64(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        0
    }

    holds!(
        bswap16_range,
        bswap32_range,
        bswap64_range,
        be16_range,
        be32_range,
        be64_range,
        le16_range,
        le32_range,
        le64_range     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bswap.c:97`, `bswap_reset_reg_id` ("BSWAP, reset reg
/// id"): `be16` gives `r0` a value of its own, so the comparison of `r0`
/// with 1 leaves the copy in `r1` unbounded, and the frame access at
/// `r10 - 512 + r1` stays outside every range. `__failure __msg("math
/// between fp pointer and register with unbounded min value is not
/// allowed")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn bswap_reset_reg_id(time: u64) -> u64 {
        let mut bytes = [0_u8; 512];
        let frame = &mut bytes;
        let r10: u64 = 512;
        let mut r0 = time;
        let r1 = r0;
        r0 = u64::from(low16(r0).swap_bytes());
        if r0 == 1 {
            let mut r2 = r10;
            r2 = r2.wrapping_add_signed(-512);
            r2 = r2.wrapping_add(r1);
            frame[offset(r2)] = 0;
        }
        r0 = 0;
        r0
    }

    breaks!(bswap_reset_reg_id      => [LinuxSafe, XDP]);
};

/// `progs/verifier_bswap.c:126`, `dummy_test` ("cpuv4 is not supported by
/// compiler or jit, use a dummy test"): the program a compiler without the
/// cpuv4 instructions builds in place of the file, returning 0.
/// `__success`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn dummy_test() -> u64 {
        0
    }

    holds!(dummy_test      => [LinuxSafe, XDP]);
};

/// `verifier/basic_instr.c:179`, "invalid 64-bit BPF_END with BPF_TO_BE":
/// `BPF_ALU64 | BPF_END | BPF_TO_BE` with `imm = 32` names an encoding
/// outside the instruction set, the 64-bit swap taking `BPF_TO_LE` alone.
/// `.errstr = "unknown opcode df"`, `.result = REJECT`: the kernel ends the
/// load.
const _: () = {
    #[inline(never)]
    fn invalid_64_bit_bpf_end_with_bpf_to_be() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xb4, 0, 0, 0, 0),
            instruction(0xdf, 0, 0, 0, 32),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    breaks!(invalid_64_bit_bpf_end_with_bpf_to_be      => [LinuxSafe, XDP]);
};

/// `progs/test_endian.c:24`, `sys_enter`: `__builtin_bswap16`,
/// `__builtin_bswap32` and `__builtin_bswap64` of the globals `in16`, `in32`
/// and `in64` into `out16`, `out32` and `out64`, and `___bpf_swab16`,
/// `___bpf_swab32` and `___bpf_swab64` of `IN16` (`0x1234`), `IN32`
/// (`0x12345678U`) and `IN64` (`0x123456789abcdef0ULL`) into `const16`,
/// `const32` and `const64`, returning 0. `prog_tests/endian.c` states
/// `CHECK(!skel, "skel_open", "failed to open skeleton\n")` on
/// `test_endian__open_and_load()` and reads `0x3412`, `0x78563412` and
/// `0xf0debc9a78563412` from every output: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn sys_enter(
        in16: &u16,
        in32: &u32,
        in64: &u64,
        out16: &mut u16,
        out32: &mut u32,
        out64: &mut u64,
        const16: &mut u16,
        const32: &mut u32,
        const64: &mut u64,
    ) -> u64 {
        *out16 = in16.swap_bytes();
        *out32 = in32.swap_bytes();
        *out64 = in64.swap_bytes();
        *const16 = 0x1234_u16.swap_bytes();
        *const32 = 0x12345678_u32.swap_bytes();
        *const64 = 0x123456789abcdef0_u64.swap_bytes();
        0
    }

    holds!(sys_enter      => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/errors/err-endian-size.data`, `err_endian_size`: `be` on
/// `r1` with the immediate 48 (`0x00000030000001dc`), then
/// `0x00000000000010b7` and `exit`. uBPF `validate` ends the load at its
/// first instruction (`-- error Failed to load code: invalid endian immediate
/// at PC 0`), and the kernel ends the same form (`BPF_END uses reserved
/// fields`, an immediate other than 16, 32 and 64): both checkers end the
/// load.
const _: () = {
    #[inline(never)]
    fn err_endian_size() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xdc, 1, 0, 0, 48),
            instruction(0xb7, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    #[inline(never)]
    fn err_endian_size_kernel() -> u64 {
        const PROGRAM: [u64; 3] = [
            instruction(0xdc, 1, 0, 0, 48),
            instruction(0xb7, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        execute(&PROGRAM)
    }

    breaks!(err_endian_size      => [EBPF]);
    breaks!(err_endian_size_kernel      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:7943`.
const _: () = {
    #[inline(never)]
    fn alu_end_from_be_16_0x0123456789abcdef_0xcdef() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = u64::from(low16(r0).swap_bytes());
        r0
    }

    #[inline(never)]
    fn alu_end_be_16_instructions() -> u64 {
        const PROGRAM: [u64; 4] = [
            instruction(0x18, 0, 0, 0, -1985229329),
            instruction(0x00, 0, 0, 0, 19088743),
            instruction(0xdc, 0, 0, 0, 16),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0xefcd_u64);
        result
    }

    #[inline(never)]
    fn alu_end_from_be_32_0x0123456789abcdef_0x89abcdef() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = u64::from(low32(r0).swap_bytes());
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_end_be_32_instructions() -> u64 {
        const PROGRAM: [u64; 7] = [
            instruction(0x18, 0, 0, 0, -1985229329),
            instruction(0x00, 0, 0, 0, 19088743),
            instruction(0xdc, 0, 0, 0, 32),
            instruction(0xbf, 1, 0, 0, 0),
            instruction(0x77, 1, 0, 0, 32),
            instruction(0x0c, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0xefcdab89_u64);
        result
    }

    #[inline(never)]
    fn alu_end_from_be_64_0x0123456789abcdef_0x89abcdef() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0.swap_bytes();
        r0
    }

    #[inline(never)]
    fn alu_end_be_64_instructions() -> u64 {
        const PROGRAM: [u64; 4] = [
            instruction(0x18, 0, 0, 0, -1985229329),
            instruction(0x00, 0, 0, 0, 19088743),
            instruction(0xdc, 0, 0, 0, 64),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0xefcdab8967452301_u64);
        result
    }

    #[inline(never)]
    fn alu_end_from_be_64_0x0123456789abcdef_32_0x01234567() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0.swap_bytes();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu_end_from_be_16_0xfedcba9876543210_0x3210() -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = u64::from(low16(r0).swap_bytes());
        r0
    }

    #[inline(never)]
    fn alu_end_from_be_32_0xfedcba9876543210_0x76543210() -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = u64::from(low32(r0).swap_bytes());
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_end_from_be_64_0xfedcba9876543210_0x76543210() -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = r0.swap_bytes();
        r0
    }

    #[inline(never)]
    fn alu_end_from_be_64_0xfedcba9876543210_32_0xfedcba98() -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = r0.swap_bytes();
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu_end_from_be_16_0x0123456789abcdef_0xcdef,
        alu_end_from_be_32_0x0123456789abcdef_0x89abcdef,
        alu_end_from_be_64_0x0123456789abcdef_0x89abcdef,
        alu_end_from_be_64_0x0123456789abcdef_32_0x01234567,
        alu_end_from_be_16_0xfedcba9876543210_0x3210,
        alu_end_from_be_32_0xfedcba9876543210_0x76543210,
        alu_end_from_be_64_0xfedcba9876543210_0x76543210,
        alu_end_from_be_64_0xfedcba9876543210_32_0xfedcba98     => [EBPF, LinuxSafe, XDP]
    );

    holds!(
        alu_end_be_16_instructions,
        alu_end_be_32_instructions,
        alu_end_be_64_instructions => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:8041`.
const _: () = {
    #[inline(never)]
    fn alu_end_from_le_16_0x0123456789abcdef_0xefcd() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = u64::from(low16(r0));
        r0
    }

    #[inline(never)]
    fn alu_end_le_16_instructions() -> u64 {
        const PROGRAM: [u64; 4] = [
            instruction(0x18, 0, 0, 0, -1985229329),
            instruction(0x00, 0, 0, 0, 19088743),
            instruction(0xd4, 0, 0, 0, 16),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0xcdef_u64);
        result
    }

    #[inline(never)]
    fn alu_end_from_le_32_0x0123456789abcdef_0xefcdab89() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = u64::from(low32(r0));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_end_le_32_instructions() -> u64 {
        const PROGRAM: [u64; 7] = [
            instruction(0x18, 0, 0, 0, -1985229329),
            instruction(0x00, 0, 0, 0, 19088743),
            instruction(0xd4, 0, 0, 0, 32),
            instruction(0xbf, 1, 0, 0, 0),
            instruction(0x77, 1, 0, 0, 32),
            instruction(0x0c, 0, 1, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0x89abcdef_u64);
        result
    }

    #[inline(never)]
    fn alu_end_from_le_64_0x0123456789abcdef_0x67452301() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = core::convert::identity(r0);
        r0
    }

    #[inline(never)]
    fn alu_end_le_64_instructions() -> u64 {
        const PROGRAM: [u64; 4] = [
            instruction(0x18, 0, 0, 0, -1985229329),
            instruction(0x00, 0, 0, 0, 19088743),
            instruction(0xd4, 0, 0, 0, 64),
            instruction(0x95, 0, 0, 0, 0),
        ];
        let result = execute(&PROGRAM);
        assert!(result == 0x0123456789abcdef_u64);
        result
    }

    #[inline(never)]
    fn alu_end_from_le_64_0x0123456789abcdef_32_0xefcdab89() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = core::convert::identity(r0);
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu_end_from_le_16_0xfedcba9876543210_0x1032() -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = u64::from(low16(r0));
        r0
    }

    #[inline(never)]
    fn alu_end_from_le_32_0xfedcba9876543210_0x10325476() -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = u64::from(low32(r0));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_end_from_le_64_0xfedcba9876543210_0x10325476() -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = core::convert::identity(r0);
        r0
    }

    #[inline(never)]
    fn alu_end_from_le_64_0xfedcba9876543210_32_0x98badcfe() -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = core::convert::identity(r0);
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        alu_end_from_le_16_0x0123456789abcdef_0xefcd,
        alu_end_from_le_32_0x0123456789abcdef_0xefcdab89,
        alu_end_from_le_64_0x0123456789abcdef_0x67452301,
        alu_end_from_le_64_0x0123456789abcdef_32_0xefcdab89,
        alu_end_from_le_16_0xfedcba9876543210_0x1032,
        alu_end_from_le_32_0xfedcba9876543210_0x10325476,
        alu_end_from_le_64_0xfedcba9876543210_0x10325476,
        alu_end_from_le_64_0xfedcba9876543210_32_0x98badcfe     => [EBPF, LinuxSafe, XDP]
    );

    holds!(
        alu_end_le_16_instructions,
        alu_end_le_32_instructions,
        alu_end_le_64_instructions => [EBPF, LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `lib/test_bpf.c:8139`.
const _: () = {
    #[inline(never)]
    fn bswap_16_0x0123456789abcdef_0xefcd() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = u64::from(low16(r0).swap_bytes());
        r0
    }

    #[inline(never)]
    fn bswap_32_0x0123456789abcdef_0xefcdab89() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = u64::from(low32(r0).swap_bytes());
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn bswap_64_0x0123456789abcdef_0x67452301() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0.swap_bytes();
        r0
    }

    #[inline(never)]
    fn bswap_64_0x0123456789abcdef_32_0xefcdab89() -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0.swap_bytes();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn bswap_16_0xfedcba9876543210_0x1032() -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = u64::from(low16(r0).swap_bytes());
        r0
    }

    #[inline(never)]
    fn bswap_32_0xfedcba9876543210_0x10325476() -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = u64::from(low32(r0).swap_bytes());
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn bswap_64_0xfedcba9876543210_0x98badcfe() -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = r0.swap_bytes();
        r0
    }

    #[inline(never)]
    fn bswap_64_0xfedcba9876543210_32_0x10325476() -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = r0.swap_bytes();
        let r0 = r0 >> 32;
        r0
    }

    holds!(
        bswap_16_0x0123456789abcdef_0xefcd,
        bswap_32_0x0123456789abcdef_0xefcdab89,
        bswap_64_0x0123456789abcdef_0x67452301,
        bswap_64_0x0123456789abcdef_32_0xefcdab89,
        bswap_16_0xfedcba9876543210_0x1032,
        bswap_32_0xfedcba9876543210_0x10325476,
        bswap_64_0xfedcba9876543210_0x98badcfe,
        bswap_64_0xfedcba9876543210_32_0x10325476     => [EBPF, LinuxSafe, XDP]
    );
};
