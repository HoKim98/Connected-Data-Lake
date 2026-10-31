//! Alignment: the known bits the kernel tracks through constants, shifts,
//! additions and multiplications (`var_off`), and the alignment of packet
//! accesses at constant and variable offsets from `skb->data` with the
//! two-byte `NET_IP_ALIGN` the kernel assumes for the packet start.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_align.c`: `mov`, `shift`, `addsub`, `mul`,
//!   `unknown_shift`, `unknown_mul`, `packet_const_offset`,
//!   `packet_variable_offset`, `packet_variable_offset_2`,
//!   `dubious_pointer_arithmetic`, `variable_subtraction`,
//!   `pointer_variable_subtraction` (the programs `prog_tests/align.c` carried
//!   before the kernel moved them into this file).

use super::*;

/// `__LOAD_UNKNOWN` of `progs/verifier_align.c`: `r0 = r2 + 8; if r3 >= r0
/// goto LBL; exit` returns the moved packet pointer where the packet ends
/// before 8 bytes, and `DST = *(u8 *)(r2 + 0)` reads the first byte.
#[rustc_macro_transparency = "semiopaque"]
macro load_unknown($r2:ident, $r3:ident) {{
    let r0 = $r2.wrapping_add(8);
    if 8 > $r3 {
        return address(r0);
    }
    load8($r2, 0)
}}

/// `progs/verifier_align.c:13` to `:93`, the known constants (`mov`,
/// `shift`, `addsub`, `mul`): `r3` and `r4` take 2, 4, 8, 16, 32; `1 << 4 >>
/// 4` and `32 >> 4`; `4 + 4 + 2` and `8 + 4 + 2`; and `7 * 1 * 2 * 4`, each
/// step in the log (`__msg("0: {{.*}} R3=2")` to `__msg("3: {{.*}}R3=56")`).
/// `SEC("tc") __success __log_level(2) __flag(BPF_F_ANY_ALIGNMENT)`: the
/// kernel loads each program.
const _: () = {
    #[inline(never)]
    fn mov(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut _r3: u64 = 2;
        _r3 = 4;
        _r3 = 8;
        _r3 = 16;
        _r3 = 32;
        0
    }

    #[inline(never)]
    fn shift(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut r3: u64 = 1;
        r3 <<= 1;
        r3 <<= 1;
        r3 <<= 1;
        r3 <<= 1;
        r3 >>= 4;
        let mut r4: u64 = 32;
        r4 >>= 1;
        r4 >>= 1;
        r4 >>= 1;
        r4 >>= 1;
        let _ = (r3, r4);
        0
    }

    #[inline(never)]
    fn addsub(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut r3: u64 = 4;
        r3 = r3.wrapping_add(4);
        r3 = r3.wrapping_add(2);
        let mut r4: u64 = 8;
        r4 = r4.wrapping_add(4);
        r4 = r4.wrapping_add(2);
        let _ = (r3, r4);
        0
    }

    #[inline(never)]
    fn mul(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut r3: u64 = 7;
        r3 = r3.wrapping_mul(1);
        r3 = r3.wrapping_mul(2);
        r3 = r3.wrapping_mul(4);
        let _ = r3;
        0
    }

    holds!(mov, shift, addsub, mul => [LinuxSafe, XDP]);
};

/// `progs/verifier_align.c:131` and `:169`, `unknown_shift` and
/// `unknown_mul`: the first packet byte, read past the check that 8 bytes
/// stand, passes four shifts left by 1, and a second byte `<< 5` passes
/// four shifts right by 1; and the byte passes `* 1`, `* 2`, `* 4` and `* 8
/// * 2` into `r4`, each result keeping its known low zero bits in the log.
/// `SEC("tc") __success __log_level(2) __flag(BPF_F_ANY_ALIGNMENT)`: the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn unknown_shift(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r3_value = load_unknown!(r2, r3);
        r3_value <<= 1;
        r3_value <<= 1;
        r3_value <<= 1;
        r3_value <<= 1;
        let mut r4 = load_unknown!(r2, r3);
        r4 <<= 5;
        r4 >>= 1;
        r4 >>= 1;
        r4 >>= 1;
        r4 >>= 1;
        let _ = (r3_value, r4);
        0
    }

    #[inline(never)]
    fn unknown_mul(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let r3_value = load_unknown!(r2, r3);
        let r4 = r3_value;
        let _r4 = r4.wrapping_mul(1);
        let r4 = r3_value;
        let _r4 = r4.wrapping_mul(2);
        let r4 = r3_value;
        let _r4 = r4.wrapping_mul(4);
        let r4 = r3_value;
        let r4 = r4.wrapping_mul(8);
        let _r4 = r4.wrapping_mul(2);
        0
    }

    pending!(unknown_shift, unknown_mul => [LinuxSafe, XDP]);
};

/// `progs/verifier_align.c:203`, `packet_const_offset`: `r5 = r2 + 14`
/// checked through `r5 + 4` against `data_end`, then loads of 1, 2 and 4
/// bytes at `r5 + 0` to `r5 + 3`, each at the alignment `NET_IP_ALIGN + 14`
/// admits (`__msg("9: {{.*}} R5=pkt(r=18,imm=14)")`). `SEC("tc") __success
/// __log_level(2)`, without `BPF_F_ANY_ALIGNMENT`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn packet_const_offset(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let r5 = r2.wrapping_add(14);
        let r0: u64 = 0;
        if 14 + 4 > r3 {
            return r0;
        }
        let _r4 = load8(r5, 0);
        let _r4 = load8(r5, 1);
        let _r4 = load8(r5, 2);
        let _r4 = load8(r5, 3);
        let _r4 = load16(r5, 0);
        let _r4 = load16(r5, 2);
        let _r4 = load32(r5, 0);
        0
    }

    pending!(packet_const_offset => [LinuxSafe, XDP]);
};

/// `progs/verifier_align.c:239` and `:350`, `packet_variable_offset` and
/// `packet_variable_offset_2`: the first packet byte `<< 2` moves the
/// packet pointer together with the constant 14 in three orders (`14 +
/// 4n`, `4n + 14`, `14 + 4n + 4 + 4n`) before a 4-byte load past each check
/// of 4 more bytes (`__msg("11: {{.*}} R5=pkt(id=1,{{[^)]*}},var_off=(0x2;
/// 0x7fc)")`); the second adds `(4n + 14)` and then `(word & 0xff) << 2`,
/// the word read through the first move. `SEC("tc") __success
/// __log_level(2) __flag(BPF_F_ANY_ALIGNMENT)`: the kernel loads both
/// programs.
const _: () = {
    #[inline(never)]
    fn packet_variable_offset(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r6 = load_unknown!(r2, r3);
        r6 <<= 2;
        let off = 14_usize.wrapping_add(offset(r6));
        let r5 = r2.wrapping_add(off);
        if off.wrapping_add(4) > r3 {
            return address(r2.wrapping_add(8));
        }
        let _r4 = load32(r5, 0);
        let off = offset(r6).wrapping_add(14);
        let r5 = r2.wrapping_add(off);
        if off.wrapping_add(4) > r3 {
            return address(r2.wrapping_add(8));
        }
        let _r4 = load32(r5, 0);
        let off = 14_usize
            .wrapping_add(offset(r6))
            .wrapping_add(4)
            .wrapping_add(offset(r6));
        let r5 = r2.wrapping_add(off);
        if off.wrapping_add(4) > r3 {
            return address(r2.wrapping_add(8));
        }
        let _r4 = load32(r5, 0);
        0
    }

    #[inline(never)]
    fn packet_variable_offset_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r6 = load_unknown!(r2, r3);
        r6 <<= 2;
        r6 = r6.wrapping_add(14);
        let off = offset(r6);
        let r5 = r2.wrapping_add(off);
        if off.wrapping_add(4) > r3 {
            return address(r2.wrapping_add(8));
        }
        let mut r6 = load32(r5, 0);
        r6 &= 0xff;
        r6 <<= 2;
        let off = off.wrapping_add(offset(r6));
        let r5 = r2.wrapping_add(off);
        if off.wrapping_add(4) > r3 {
            return address(r2.wrapping_add(8));
        }
        let _r6 = load32(r5, 0);
        0
    }

    pending!(
        packet_variable_offset,
        packet_variable_offset_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_align.c:421`, `dubious_pointer_arithmetic`: `data_end -
/// data` turns the two packet pointers into an unbounded scalar, `<< 2;
/// += 14`, checked `s>= 0` alone, moves the packet pointer. `SEC("tc")
/// __failure __log_level(2) __msg("pkt pointer offset -9223372036854775808
/// is not allowed")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn dubious_pointer_arithmetic(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = r2.wrapping_add(packet.len());
        let r0: u64 = 0;
        let mut r5 = address(r3);
        r5 = r5.wrapping_sub(address(r2));
        r5 <<= 2;
        r5 = r5.wrapping_add(14);
        if r5.cast_signed() < 0 {
            return r0;
        }
        let r6 = r2.wrapping_add(offset(r5));
        if offset(r5).wrapping_add(4) > packet.len() {
            return r0;
        }
        load32(r6, 0)
    }

    breaks!(dubious_pointer_arithmetic => [LinuxSafe, XDP]);
};

/// `progs/verifier_align.c:469` and `:524`, `variable_subtraction` and
/// `pointer_variable_subtraction`: `(4n + 14) - 4m`, checked `s>= 0`, moves
/// the packet pointer before a 4-byte load; and the packet pointer moves
/// back by `((n & 0xf) << 2) + 14` and forward by `(n << 2) + 76` before a
/// 4-byte load past the check of 4 more bytes. `SEC("tc") __success
/// __log_level(2) __flag(BPF_F_ANY_ALIGNMENT)`: the kernel loads both
/// programs.
const _: () = {
    #[inline(never)]
    fn variable_subtraction(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r6 = load_unknown!(r2, r3);
        let mut r7 = r6;
        r6 <<= 2;
        r6 = r6.wrapping_add(14);
        r7 <<= 2;
        r6 = r6.wrapping_sub(r7);
        if r6.cast_signed() < 0 {
            return address(r2.wrapping_add(8));
        }
        let r5 = r2.wrapping_add(offset(r6));
        if offset(r6).wrapping_add(4) > r3 {
            return address(r2.wrapping_add(8));
        }
        load32(r5, 0)
    }

    #[inline(never)]
    fn pointer_variable_subtraction(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r6 = load_unknown!(r2, r3);
        let mut r7 = r6;
        r6 &= 0xf;
        r6 <<= 2;
        r6 = r6.wrapping_add(14);
        let mut r5 = r2.wrapping_sub(offset(r6));
        r7 <<= 2;
        r7 = r7.wrapping_add(76);
        r5 = r5.wrapping_add(offset(r7));
        let off = offset(r7).wrapping_sub(offset(r6));
        if off.wrapping_add(4) > r3 {
            return address(r2.wrapping_add(8));
        }
        load32(r5, 0)
    }

    pending!(
        variable_subtraction,
        pointer_variable_subtraction,
        => [LinuxSafe, XDP]
    );
};
