use super::*;

/// `__LOAD_UNKNOWN` of `progs/verifier_align.c`: `r0 = r2 + 8; if r3 >= r0
/// goto LBL; exit` returns the moved packet pointer where the packet ends
/// before 8 bytes, and `DST = *(u8 *)(r2 + 0)` reads the first byte.
#[rustc_macro_transparency = "semiopaque"]
macro load_unknown($r2:ident, $r3:ident, $fallback:expr) {{
    if 8 > $r3 {
        return $fallback;
    }
    load8($r2, 0)
}}

/// Arithmetic and memory boundaries from progs/verifier_align.c:13.
const _: () = {
    #[inline(never)]
    fn mov() -> u64 {
        let mut _r3: u64 = 2;
        _r3 = 4;
        _r3 = 8;
        _r3 = 16;
        _r3 = 32;
        0
    }

    #[inline(never)]
    fn shift() -> u64 {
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
    fn addsub() -> u64 {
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
    fn mul() -> u64 {
        let mut r3: u64 = 7;
        r3 = r3.wrapping_mul(1);
        r3 = r3.wrapping_mul(2);
        r3 = r3.wrapping_mul(4);
        let _ = r3;
        0
    }

    holds!(mov, shift, addsub, mul      => [LinuxSafe, XDP]);
};

/// Arithmetic and memory boundaries from progs/verifier_align.c:131. Scalar
/// exits retain the same arithmetic and memory boundaries; address exits carry
/// the negative demand.
const _: () = {
    #[inline(never)]
    fn unknown_shift(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r3_value = load_unknown!(r2, r3, address(r2.wrapping_add(8)));
        r3_value <<= 1;
        r3_value <<= 1;
        r3_value <<= 1;
        r3_value <<= 1;
        let mut r4 = load_unknown!(r2, r3, address(r2.wrapping_add(8)));
        r4 <<= 5;
        r4 >>= 1;
        r4 >>= 1;
        r4 >>= 1;
        r4 >>= 1;
        let _ = (r3_value, r4);
        0
    }

    // The matching positive path returns a scalar on every exit.
    #[inline(never)]
    fn unknown_shift_scalar_return(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r3_value = load_unknown!(r2, r3, 0);
        r3_value <<= 1;
        r3_value <<= 1;
        r3_value <<= 1;
        r3_value <<= 1;
        let mut r4 = load_unknown!(r2, r3, 0);
        r4 <<= 5;
        r4 >>= 1;
        r4 >>= 1;
        r4 >>= 1;
        r4 >>= 1;
        let _ = (r3_value, r4);
        0
    }

    #[inline(never)]
    fn unknown_mul(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let r3_value = load_unknown!(r2, r3, address(r2.wrapping_add(8)));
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

    // The matching positive path returns a scalar on every exit.
    #[inline(never)]
    fn unknown_mul_scalar_return(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let r3_value = load_unknown!(r2, r3, 0);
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

    holds!(unknown_shift_scalar_return, unknown_mul_scalar_return      => [LinuxSafe, XDP]);

    breaks!(unknown_shift => [LinuxSafe, XDP]);

    breaks!(unknown_mul => [LinuxSafe, XDP]);
};

/// Arithmetic and memory boundaries from progs/verifier_align.c:203.
const _: () = {
    #[inline(never)]
    fn packet_const_offset(packet: &[u8]) -> u64 {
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

    holds!(packet_const_offset      => [LinuxSafe, XDP]);
};

/// Arithmetic and memory boundaries from progs/verifier_align.c:239. Scalar
/// exits retain the same arithmetic and memory boundaries; address exits carry
/// the negative demand.
const _: () = {
    #[inline(never)]
    fn packet_variable_offset(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r6 = load_unknown!(r2, r3, address(r2.wrapping_add(8)));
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

    // The matching positive path returns a scalar on every exit.
    #[inline(never)]
    fn packet_variable_offset_scalar_return(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r6 = load_unknown!(r2, r3, 0);
        r6 <<= 2;
        let off = 14_usize.wrapping_add(offset(r6));
        let r5 = r2.wrapping_add(off);
        if off.wrapping_add(4) > r3 {
            return 0;
        }
        let _r4 = load32(r5, 0);
        let off = offset(r6).wrapping_add(14);
        let r5 = r2.wrapping_add(off);
        if off.wrapping_add(4) > r3 {
            return 0;
        }
        let _r4 = load32(r5, 0);
        let off = 14_usize
            .wrapping_add(offset(r6))
            .wrapping_add(4)
            .wrapping_add(offset(r6));
        let r5 = r2.wrapping_add(off);
        if off.wrapping_add(4) > r3 {
            return 0;
        }
        let _r4 = load32(r5, 0);
        0
    }

    #[inline(never)]
    fn packet_variable_offset_2(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r6 = load_unknown!(r2, r3, address(r2.wrapping_add(8)));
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

    // The matching positive path returns a scalar on every exit.
    #[inline(never)]
    fn packet_variable_offset_2_scalar_return(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r6 = load_unknown!(r2, r3, 0);
        r6 <<= 2;
        r6 = r6.wrapping_add(14);
        let off = offset(r6);
        let r5 = r2.wrapping_add(off);
        if off.wrapping_add(4) > r3 {
            return 0;
        }
        let mut r6 = load32(r5, 0);
        r6 &= 0xff;
        r6 <<= 2;
        let off = off.wrapping_add(offset(r6));
        let r5 = r2.wrapping_add(off);
        if off.wrapping_add(4) > r3 {
            return 0;
        }
        let _r6 = load32(r5, 0);
        0
    }

    holds!(
        packet_variable_offset_scalar_return,
        packet_variable_offset_2_scalar_return     => [LinuxSafe, XDP]);

    breaks!(packet_variable_offset => [LinuxSafe, XDP]);

    breaks!(packet_variable_offset_2 => [LinuxSafe, XDP]);
};

/// Arithmetic and memory boundaries from progs/verifier_align.c:421.
const _: () = {
    #[inline(never)]
    fn dubious_pointer_arithmetic(packet: &[u8]) -> u64 {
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

    breaks!(dubious_pointer_arithmetic      => [LinuxSafe, XDP]);
};

/// Arithmetic and memory boundaries from progs/verifier_align.c:469. Scalar
/// exits retain the same arithmetic and memory boundaries; address exits carry
/// the negative demand.
const _: () = {
    #[inline(never)]
    fn variable_subtraction(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r6 = load_unknown!(r2, r3, address(r2.wrapping_add(8)));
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

    // The matching positive path returns a scalar on every exit.
    #[inline(never)]
    fn variable_subtraction_scalar_return(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r6 = load_unknown!(r2, r3, 0);
        let mut r7 = r6;
        r6 <<= 2;
        r6 = r6.wrapping_add(14);
        r7 <<= 2;
        r6 = r6.wrapping_sub(r7);
        if r6.cast_signed() < 0 {
            return 0;
        }
        let r5 = r2.wrapping_add(offset(r6));
        if offset(r6).wrapping_add(4) > r3 {
            return 0;
        }
        load32(r5, 0)
    }

    #[inline(never)]
    fn pointer_variable_subtraction(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r6 = load_unknown!(r2, r3, address(r2.wrapping_add(8)));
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

    // The matching positive path returns a scalar on every exit.
    #[inline(never)]
    fn pointer_variable_subtraction_scalar_return(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let mut r6 = load_unknown!(r2, r3, 0);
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
            return 0;
        }
        load32(r5, 0)
    }

    holds!(
        variable_subtraction_scalar_return,
        pointer_variable_subtraction_scalar_return     => [LinuxSafe, XDP]);

    breaks!(variable_subtraction => [LinuxSafe, XDP]);

    breaks!(pointer_variable_subtraction => [LinuxSafe, XDP]);
};
