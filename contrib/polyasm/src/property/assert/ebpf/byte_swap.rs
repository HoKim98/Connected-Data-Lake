//! Byte swaps: the values `bswap16`, `bswap32`, `bswap64` and the `be` and
//! `le` conversions answer, the ranges the kernel tracks through them, and
//! the encodings outside the instruction set.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_bswap.c`: `bswap_16`, `bswap_32`, `bswap_64`, the nine
//!   `BSWAP_RANGE_TEST` programs (`bswap16_range`, `bswap32_range`,
//!   `bswap64_range`, `be16_range`, `be32_range`, `be64_range`, `le16_range`,
//!   `le32_range`, `le64_range`), `bswap_reset_reg_id` and the `dummy_test` of
//!   compilers without the cpuv4 instructions.
//! - `verifier/basic_instr.c`: "invalid 64-bit BPF_END with BPF_TO_BE".
//! - `progs/test_endian.c`, with the verdict `prog_tests/endian.c` states on
//!   `test_endian__open_and_load`: `sys_enter`.
//!
//! The family gathers, below `3rd/ubpf/tests/errors`, the byte swap of the
//! uBPF suite: `err-endian-size.data`.
//!
//! A program of the suite the kernel judges too reads twice, as the module
//! doc of the eBPF checks states: the uBPF reading under the name of the
//! program carries the eBPF verdict, and the kernel reading under the same
//! name plus `_kernel` opens with the `struct __sk_buff` of
//! `BPF_PROG_TYPE_SOCKET_FILTER`, holds the same instructions and carries the
//! Kernel Safe and Express Data Path verdicts.
//!
//! The family gathers, below the kernel tree, the `INTERNAL` programs of
//! `tests[]` of `lib/test_bpf.c` that swap or keep bytes (`ALU_END_FROM_BE`,
//! `ALU_END_FROM_LE`, `BSWAP`), each under its description in snake case, with
//! the reading the module doc of the eBPF checks gives these programs.

use super::*;

/// `progs/verifier_bswap.c:13`, `bswap_16` ("BSWAP, 16"): `bswap16` of
/// `0xff23` answers `0x23ff`. `__success __success_unpriv __retval(0x23ff)`:
/// the kernel loads the program for both loaders.
///
/// The unprivileged loader reads as `bswap_16_unprivileged`: the kernel loads
/// the program for it.
const _: () = {
    #[inline(never)]
    fn bswap_16(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0xff23;
        r0 = u64::from(low16(r0).swap_bytes());
        r0
    }

    #[inline(never)]
    fn bswap_16_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0xff23;
        r0 = u64::from(low16(r0).swap_bytes());
        r0
    }

    holds!(bswap_16, bswap_16_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_bswap.c:25`, `bswap_32` ("BSWAP, 32"): `bswap32` of
/// `0xff23` answers `0x23ff0000`. `__success __success_unpriv
/// __retval(0x23ff0000)`: the kernel loads the program for both loaders.
///
/// The unprivileged loader reads as `bswap_32_unprivileged`: the kernel loads
/// the program for it.
const _: () = {
    #[inline(never)]
    fn bswap_32(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0xff23;
        r0 = u64::from(low32(r0).swap_bytes());
        r0
    }

    #[inline(never)]
    fn bswap_32_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0xff23;
        r0 = u64::from(low32(r0).swap_bytes());
        r0
    }

    holds!(bswap_32, bswap_32_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_bswap.c:37`, `bswap_64` ("BSWAP, 64"): `bswap64` of
/// `0xff12ff34ff56ff78` answers `0x78ff56ff34ff12ff`, whose low 32 bits are
/// the return value. `__success __success_unpriv __retval(0x34ff12ff)`: the
/// kernel loads the program for both loaders.
///
/// The unprivileged loader reads as `bswap_64_unprivileged`: the kernel loads
/// the program for it.
const _: () = {
    #[inline(never)]
    fn bswap_64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0xff12ff34ff56ff78;
        r0 = r0.swap_bytes();
        r0
    }

    #[inline(never)]
    fn bswap_64_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0xff12ff34ff56ff78;
        r0 = r0.swap_bytes();
        r0
    }

    holds!(bswap_64, bswap_64_unprivileged => [LinuxSafe, XDP]);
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
    fn bswap16_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = u64::from(low16(r0).swap_bytes());
        let r2: u64 = 0x3f;
        if r0 > r2 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn bswap32_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = u64::from(low32(r0).swap_bytes());
        let r2: u64 = 0x3f0000;
        if r0 > r2 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn bswap64_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = r0.swap_bytes();
        let r2: u64 = 0x3f000000000000;
        if r0 > r2 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn be16_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = u64::from(low16(r0).swap_bytes());
        let r2: u64 = 0x3f;
        if r0 > r2 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn be32_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = u64::from(low32(r0).swap_bytes());
        let r2: u64 = 0x3f0000;
        if r0 > r2 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn be64_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = r0.swap_bytes();
        let r2: u64 = 0x3f000000000000;
        if r0 > r2 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn le16_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = u64::from(low16(r0));
        let r2: u64 = 0x3f00;
        if r0 > r2 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn le32_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        r0 = u64::from(low32(r0));
        let r2: u64 = 0x3f00;
        if r0 > r2 {
            return ended();
        }
        0
    }

    #[inline(never)]
    fn le64_range(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let mut r0 = random;
        r0 &= 0x3f00;
        let r2: u64 = 0x3f00;
        if r0 > r2 {
            return ended();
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
        le64_range,
        => [LinuxSafe, XDP]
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
    fn bswap_reset_reg_id(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        time: u64,
    ) -> u64 {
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

    breaks!(bswap_reset_reg_id => [LinuxSafe, XDP]);
};

/// `progs/verifier_bswap.c:126`, `dummy_test` ("cpuv4 is not supported by
/// compiler or jit, use a dummy test"): the program a compiler without the
/// cpuv4 instructions builds in place of the file, returning 0.
/// `__success`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn dummy_test(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        0
    }

    holds!(dummy_test => [LinuxSafe, XDP]);
};

/// `verifier/basic_instr.c:179`, "invalid 64-bit BPF_END with BPF_TO_BE":
/// `BPF_ALU64 | BPF_END | BPF_TO_BE` with `imm = 32` names an encoding
/// outside the instruction set, the 64-bit swap taking `BPF_TO_LE` alone.
/// `.errstr = "unknown opcode df"`, `.result = REJECT`: the kernel ends the
/// load.
const _: () = {
    #[inline(never)]
    fn invalid_64_bit_bpf_end_with_bpf_to_be(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _w0: u32 = 0;
        ended()
    }

    breaks!(invalid_64_bit_bpf_end_with_bpf_to_be => [LinuxSafe, XDP]);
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
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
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

    holds!(sys_enter => [LinuxSafe, XDP]);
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
        ended()
    }

    #[inline(never)]
    fn err_endian_size_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    breaks!(err_endian_size => [EBPF]);
    breaks!(err_endian_size_kernel => [LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:7943` to `:8028`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_END_FROM_BE`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:7943`, "ALU_END_FROM_BE 16: 0x0123456789abcdef -> 0xcdef" (`{ { 0, 61389
///   } }`): the kernel and uBPF load it.
/// - `:7954`, "ALU_END_FROM_BE 32: 0x0123456789abcdef -> 0x89abcdef" (`{ { 0,
///   0xefcdab89 } }`): the kernel and uBPF load it.
/// - `:7968`, "ALU_END_FROM_BE 64: 0x0123456789abcdef -> 0x89abcdef" (`{ { 0,
///   0x67452301 } }`): the kernel and uBPF load it.
/// - `:7979`, "ALU_END_FROM_BE 64: 0x0123456789abcdef >> 32 -> 0x01234567" (`{
///   { 0, 0xefcdab89 } }`): the kernel and uBPF load it.
/// - `:7992`, "ALU_END_FROM_BE 16: 0xfedcba9876543210 -> 0x3210" (`{ { 0, 4146
///   } }`): the kernel and uBPF load it.
/// - `:8003`, "ALU_END_FROM_BE 32: 0xfedcba9876543210 -> 0x76543210" (`{ { 0,
///   0x10325476 } }`): the kernel and uBPF load it.
/// - `:8017`, "ALU_END_FROM_BE 64: 0xfedcba9876543210 -> 0x76543210" (`{ { 0,
///   0x98badcfe } }`): the kernel and uBPF load it.
/// - `:8028`, "ALU_END_FROM_BE 64: 0xfedcba9876543210 >> 32 -> 0xfedcba98" (`{
///   { 0, 0x10325476 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_end_from_be_16_0x0123456789abcdef_0xcdef(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = u64::from(low16(r0).swap_bytes());
        r0
    }

    #[inline(never)]
    fn alu_end_from_be_32_0x0123456789abcdef_0x89abcdef(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = u64::from(low32(r0).swap_bytes());
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_end_from_be_64_0x0123456789abcdef_0x89abcdef(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0.swap_bytes();
        r0
    }

    #[inline(never)]
    fn alu_end_from_be_64_0x0123456789abcdef_32_0x01234567(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0.swap_bytes();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu_end_from_be_16_0xfedcba9876543210_0x3210(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = u64::from(low16(r0).swap_bytes());
        r0
    }

    #[inline(never)]
    fn alu_end_from_be_32_0xfedcba9876543210_0x76543210(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = u64::from(low32(r0).swap_bytes());
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_end_from_be_64_0xfedcba9876543210_0x76543210(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = r0.swap_bytes();
        r0
    }

    #[inline(never)]
    fn alu_end_from_be_64_0xfedcba9876543210_32_0xfedcba98(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu_end_from_be_64_0xfedcba9876543210_32_0xfedcba98,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:8041` to `:8126`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `ALU_END_FROM_LE`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:8041`, "ALU_END_FROM_LE 16: 0x0123456789abcdef -> 0xefcd" (`{ { 0, 52719
///   } }`): the kernel and uBPF load it.
/// - `:8052`, "ALU_END_FROM_LE 32: 0x0123456789abcdef -> 0xefcdab89" (`{ { 0,
///   0x89abcdef } }`): the kernel and uBPF load it.
/// - `:8066`, "ALU_END_FROM_LE 64: 0x0123456789abcdef -> 0x67452301" (`{ { 0,
///   0x89abcdef } }`): the kernel and uBPF load it.
/// - `:8077`, "ALU_END_FROM_LE 64: 0x0123456789abcdef >> 32 -> 0xefcdab89" (`{
///   { 0, 0x1234567 } }`): the kernel and uBPF load it.
/// - `:8090`, "ALU_END_FROM_LE 16: 0xfedcba9876543210 -> 0x1032" (`{ { 0, 12816
///   } }`): the kernel and uBPF load it.
/// - `:8101`, "ALU_END_FROM_LE 32: 0xfedcba9876543210 -> 0x10325476" (`{ { 0,
///   0x76543210 } }`): the kernel and uBPF load it.
/// - `:8115`, "ALU_END_FROM_LE 64: 0xfedcba9876543210 -> 0x10325476" (`{ { 0,
///   0x76543210 } }`): the kernel and uBPF load it.
/// - `:8126`, "ALU_END_FROM_LE 64: 0xfedcba9876543210 >> 32 -> 0x98badcfe" (`{
///   { 0, 0xfedcba98 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn alu_end_from_le_16_0x0123456789abcdef_0xefcd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = u64::from(low16(r0));
        r0
    }

    #[inline(never)]
    fn alu_end_from_le_32_0x0123456789abcdef_0xefcdab89(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = u64::from(low32(r0));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_end_from_le_64_0x0123456789abcdef_0x67452301(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = core::convert::identity(r0);
        r0
    }

    #[inline(never)]
    fn alu_end_from_le_64_0x0123456789abcdef_32_0xefcdab89(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = core::convert::identity(r0);
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn alu_end_from_le_16_0xfedcba9876543210_0x1032(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = u64::from(low16(r0));
        r0
    }

    #[inline(never)]
    fn alu_end_from_le_32_0xfedcba9876543210_0x10325476(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = u64::from(low32(r0));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn alu_end_from_le_64_0xfedcba9876543210_0x10325476(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = core::convert::identity(r0);
        r0
    }

    #[inline(never)]
    fn alu_end_from_le_64_0xfedcba9876543210_32_0x98badcfe(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        alu_end_from_le_64_0xfedcba9876543210_32_0x98badcfe,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:8139` to `:8224`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `BSWAP`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:8139`, "BSWAP 16: 0x0123456789abcdef -> 0xefcd" (`{ { 0, 61389 } }`):
///   the kernel and uBPF load it.
/// - `:8150`, "BSWAP 32: 0x0123456789abcdef -> 0xefcdab89" (`{ { 0, 0xefcdab89
///   } }`): the kernel and uBPF load it.
/// - `:8164`, "BSWAP 64: 0x0123456789abcdef -> 0x67452301" (`{ { 0, 0x67452301
///   } }`): the kernel and uBPF load it.
/// - `:8175`, "BSWAP 64: 0x0123456789abcdef >> 32 -> 0xefcdab89" (`{ { 0,
///   0xefcdab89 } }`): the kernel and uBPF load it.
/// - `:8188`, "BSWAP 16: 0xfedcba9876543210 -> 0x1032" (`{ { 0, 4146 } }`): the
///   kernel and uBPF load it.
/// - `:8199`, "BSWAP 32: 0xfedcba9876543210 -> 0x10325476" (`{ { 0, 0x10325476
///   } }`): the kernel and uBPF load it.
/// - `:8213`, "BSWAP 64: 0xfedcba9876543210 -> 0x98badcfe" (`{ { 0, 0x98badcfe
///   } }`): the kernel and uBPF load it.
/// - `:8224`, "BSWAP 64: 0xfedcba9876543210 >> 32 -> 0x10325476" (`{ { 0,
///   0x10325476 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bswap_16_0x0123456789abcdef_0xefcd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = u64::from(low16(r0).swap_bytes());
        r0
    }

    #[inline(never)]
    fn bswap_32_0x0123456789abcdef_0xefcdab89(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = u64::from(low32(r0).swap_bytes());
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn bswap_64_0x0123456789abcdef_0x67452301(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0.swap_bytes();
        r0
    }

    #[inline(never)]
    fn bswap_64_0x0123456789abcdef_32_0xefcdab89(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0x123456789abcdef;
        let r0 = r0.swap_bytes();
        let r0 = r0 >> 32;
        r0
    }

    #[inline(never)]
    fn bswap_16_0xfedcba9876543210_0x1032(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = u64::from(low16(r0).swap_bytes());
        r0
    }

    #[inline(never)]
    fn bswap_32_0xfedcba9876543210_0x10325476(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = u64::from(low32(r0).swap_bytes());
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = u64::from(low32(r0).wrapping_add(low32(r1)));
        r0
    }

    #[inline(never)]
    fn bswap_64_0xfedcba9876543210_0x98badcfe(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0xfedcba9876543210;
        let r0 = r0.swap_bytes();
        r0
    }

    #[inline(never)]
    fn bswap_64_0xfedcba9876543210_32_0x10325476(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
        bswap_64_0xfedcba9876543210_32_0x10325476,
        => [EBPF, LinuxSafe, XDP]
    );
};
