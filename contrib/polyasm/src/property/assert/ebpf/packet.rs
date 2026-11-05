use core::{
    mem::MaybeUninit,
    polyasm::ebpf::{execute_with, instruction},
    ptr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
};

use super::*;

/// Scalar and memory operations from `progs/verifier_direct_packet_access.c:9`.
const _: () = {
    #[inline(never)]
    fn end_pkt_start_is_allowed(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r0 = packet.end;
        let r2 = packet.start;
        address(r0).wrapping_sub(address(r2))
    }

    #[inline(never)]
    fn direct_packet_access_test1(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 && length >= 8 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn direct_packet_access_test1_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn direct_packet_access_test2(context: &[u64; 24], packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r0: u64 = 1;
        let r4 = packet.end;
        let r3 = packet.start;
        let r5 = r3.wrapping_add(14);
        if r5 > r4 || length < 14 {
            return r0;
        }
        let _r0 = load8(r3, 7);
        let mut r4 = load8(r3, 12);
        r4 = r4.wrapping_mul(14);
        let mut r3 = packet.start;
        r3 = r3.wrapping_add(offset(r4));
        let mut r2 = load32(ptr::from_ref(context).cast::<u8>(), 0);
        r2 <<= 49;
        r2 >>= 49;
        let displacement = r4.wrapping_add(r2);
        r3 = r3.wrapping_add(offset(r2));
        let r2 = r3.wrapping_add(8);
        let r1 = packet.end;
        if r2 <= r1 && displacement.wrapping_add(8) <= length as u64 {
            let _r1 = load8(r3, 4);
        }
        0
    }

    #[inline(never)]
    fn direct_packet_access_test2_wrap(
        context: &[u64; 24],
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r0: u64 = 1;
        let r4 = packet.end;
        let r3 = packet.start;
        let r5 = r3.wrapping_add(14);
        if r5 > r4 {
            return r0;
        }
        let _r0 = load8(r3, 7);
        let mut r4 = load8(r3, 12);
        r4 = r4.wrapping_mul(14);
        let mut r3 = packet.start;
        r3 = r3.wrapping_add(offset(r4));
        let mut r2 = load32(ptr::from_ref(context).cast::<u8>(), 0);
        r2 <<= 49;
        r2 >>= 49;
        r3 = r3.wrapping_add(offset(r2));
        let r2 = r3.wrapping_add(8);
        let r1 = packet.end;
        if r2 <= r1 {
            let _r1 = load8(r3, 4);
        }
        0
    }

    #[inline(never)]
    fn direct_packet_access_test4_write(packet: &mut [u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 && length >= 8 {
            store8(r2, 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn direct_packet_access_test4_write_wrap(packet: &mut [u8]) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 {
            store8(r2, 0, address(r2));
        }
        0
    }

    holds!(end_pkt_start_is_allowed      => [LinuxSafe, XDP]);
    holds!(
        direct_packet_access_test1,
        direct_packet_access_test2,
        direct_packet_access_test4_write     => [LinuxSafe, XDP]
    );
    breaks!(
        direct_packet_access_test1_wrap,
        direct_packet_access_test2_wrap,
        direct_packet_access_test4_write_wrap => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_direct_packet_access.c:115` to `:249`, "direct packet
/// access: test5 (pkt_end >= reg, good access)" to "test10 (write
/// invalid)": with `r0 = data + 8`, the comparison `data_end >= r0` guards a
/// 1-byte load at `data` on its taken side (test5), on its other side
/// (test6) and on both (test7); test8 checks `r0 > data_end` once more on
/// the side `data_end < r0` before a load there; test9 checks `r0 >
/// data_end` on the taken side before one load and loads once more past
/// it; and test10 stores 1 byte at `data` on the side `r0 > data_end`.
/// `__success __retval(0)`, `__failure __msg("invalid access to packet")`
/// (twice), `__success __retval(0)` (twice) and `__failure __msg("invalid
/// access to packet")`: the kernel loads test5, test8 and test9 and ends the
/// load of test6, test7 and test10.
const _: () = {
    #[inline(never)]
    fn pkt_end_reg_good_access(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r3 < r0 || length < 8 {
            return 1;
        }
        let _r0 = load8(r2, 0);
        0
    }

    #[inline(never)]
    fn pkt_end_reg_good_access_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r3 < r0 {
            return 1;
        }
        let _r0 = load8(r2, 0);
        0
    }

    #[inline(never)]
    fn pkt_end_reg_bad_access(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r3 < r0 {
            let _r0 = load8(r2, 0);
            return 1;
        }
        0
    }

    #[inline(never)]
    fn pkt_end_reg_both_accesses(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r3 < r0 {
            let _r0 = load8(r2, 0);
            return 1;
        }
        let _r0 = load8(r2, 0);
        0
    }

    #[inline(never)]
    fn test8_double_test_variant_1(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if length < 8 {
            return 1;
        }
        if r3 < r0 {
            if r0 <= r3 {
                let _r0 = load8(r2, 0);
            }
            return 1;
        }
        let _r0 = load8(r2, 0);
        0
    }

    #[inline(never)]
    fn test8_double_test_variant_1_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r3 < r0 {
            if r0 <= r3 {
                let _r0 = load8(r2, 0);
            }
            return 1;
        }
        let _r0 = load8(r2, 0);
        0
    }

    #[inline(never)]
    fn test9_double_test_variant_2(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r3 < r0 || length < 8 {
            return 1;
        }
        if r0 <= r3 {
            let _r0 = load8(r2, 0);
        }
        let _r0 = load8(r2, 0);
        0
    }

    #[inline(never)]
    fn test9_double_test_variant_2_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r3 < r0 {
            return 1;
        }
        if r0 <= r3 {
            let _r0 = load8(r2, 0);
        }
        let _r0 = load8(r2, 0);
        0
    }

    #[inline(never)]
    fn packet_access_test10_write_invalid(packet: &mut [u8]) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 {
            return 0;
        }
        store8(r2, 0, address(r2));
        0
    }

    holds!(
        pkt_end_reg_good_access,
        test8_double_test_variant_1,
        test9_double_test_variant_2     => [LinuxSafe, XDP]
    );
    breaks!(
        pkt_end_reg_good_access_wrap,
        test8_double_test_variant_1_wrap,
        test9_double_test_variant_2_wrap => [LinuxSafe, XDP]
    );
    breaks!(
        pkt_end_reg_bad_access,
        pkt_end_reg_both_accesses,
        packet_access_test10_write_invalid     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_direct_packet_access.c:252` to `:362`, "direct packet
/// access: test11 (shift, good access)" to "test14 (pkt_ptr += 0,
/// CONST_IMM, good access)": past the check `data + 22 <= data_end`, `data`
/// moves by `(144 + 23) >> 3`, by `(144 + 23) & 15`, by `(14 or 24, as
/// mark > 1) + 23 & 15` and by `12 >> 4` (0), the last one before a 1-byte
/// load through the moved pointer; each returns 1, and 0 where the check
/// fails. `__success __retval(1)` (four times): the kernel loads the four
/// programs.
const _: () = {
    #[inline(never)]
    fn access_test11_shift_good_access(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 {
            return 0;
        }
        let r3: u64 = 144;
        let mut r5 = r3;
        r5 = r5.wrapping_add(23);
        r5 >>= 3;
        let _r6 = r2.wrapping_add(offset(r5));
        1
    }

    #[inline(never)]
    fn access_test12_and_good_access(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 {
            return 0;
        }
        let r3: u64 = 144;
        let mut r5 = r3;
        r5 = r5.wrapping_add(23);
        r5 &= 15;
        let _r6 = r2.wrapping_add(offset(r5));
        1
    }

    #[inline(never)]
    fn access_test13_branches_good_access(
        context: &[u64; 24],
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 {
            return 0;
        }
        let mut r3 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        let r4: u64 = 1;
        if r3 > r4 {
            r3 = 24;
        } else {
            r3 = 14;
        }
        let mut r5 = r3;
        r5 = r5.wrapping_add(23);
        r5 &= 15;
        let _r6 = r2.wrapping_add(offset(r5));
        1
    }

    #[inline(never)]
    fn _0_const_imm_good_access(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 || length < 22 {
            return 0;
        }
        let mut r5: u64 = 12;
        r5 >>= 4;
        let r6 = r2.wrapping_add(offset(r5));
        let _r0 = load8(r6, 0);
        1
    }

    #[inline(never)]
    fn _0_const_imm_good_access_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 {
            return 0;
        }
        let mut r5: u64 = 12;
        r5 >>= 4;
        let r6 = r2.wrapping_add(offset(r5));
        let _r0 = load8(r6, 0);
        1
    }

    holds!(
        access_test11_shift_good_access,
        access_test12_and_good_access,
        access_test13_branches_good_access,
        _0_const_imm_good_access     => [LinuxSafe, XDP]
    );
    breaks!(_0_const_imm_good_access_wrap => [LinuxSafe, XDP]);
};

/// `progs/verifier_direct_packet_access.c:365` to `:436`, "direct packet
/// access: test15 (spill with xadd)", "test16 (arith on data_end)" and
/// "test17 (pruning, alignment)": past the check of 8 bytes, `data` spilled
/// to `r10 - 8` takes `lock *(u64 *)(r4 + 0) += r5` (4096), and the fill
/// stores `r5` 4 bytes through it, the exit on the failed check returning
/// the moved pointer; `data_end += 16` before the check of 8 bytes and a
/// 1-byte store at `data`; and under `BPF_F_STRICT_ALIGNMENT`, `r0 = data +
/// 14`, moved by 1 more where `mark > 1`, before the check of `r0` against
/// `data_end` and a 4-byte store at `r0 - 4`. `__failure __msg("R2 invalid
/// mem access 'scalar'") __flag(BPF_F_ANY_ALIGNMENT)`, `__failure
/// __msg("R3 pointer arithmetic on pkt_end")` and `__failure
/// __msg("misaligned packet access off 2+15+-4 size 4")
/// __flag(BPF_F_STRICT_ALIGNMENT)`: the kernel ends the load of the three
/// programs.
const _: () = {
    #[inline(never)]
    fn access_test15_spill_with_xadd(packet: &mut [u8]) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 > r3 {
            return address(r0);
        }
        let r5: u64 = 4096;
        let r4 = AtomicU64::new(address(r2));
        r4.fetch_add(r5, Relaxed);
        let r2 = r4.load(Relaxed);
        store32(ptr::with_exposed_provenance_mut(offset(r2)), 0, r5);
        0
    }

    #[inline(never)]
    fn test16_arith_on_data_end(packet: &mut [u8]) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let mut r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        r3 = r3.wrapping_add(16);
        if r0 <= r3 {
            store8(r2, 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn packet_access_test17_pruning_alignment(
        context: &[u64; 24],
        packet: &mut [u8],
    ) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r7 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        let mut r0 = r2.wrapping_add(14);
        if r7 > 1 {
            r0 = r0.wrapping_add(1);
            if r0 <= r3 {
                let _r0 = ended();
            }
        } else if r0 <= r3 {
            store32(r0, -4, address(r0));
        }
        0
    }

    breaks!(
        access_test15_spill_with_xadd,
        test16_arith_on_data_end,
        packet_access_test17_pruning_alignment     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_direct_packet_access.c:439` to `:627`, "direct packet
/// access: test18 (imm += pkt_ptr, 1)" to "test24 (x += pkt_ptr, 5)": a
/// scalar plus `data`: `r0 = 8; r0 += data` checked against `data_end`
/// before a 1-byte store at `data`; past the check of 8 bytes, `r4 = 4; r4
/// += data` and a 1-byte store through it; the frame round trip of
/// `0xffffffff` (`r10 - 8`) masked by `0x7fff` plus `data`, checked with
/// `0x7fff - 1` more against `data_end` before an 8-byte store at the sum,
/// once as the first check (test20) and once past the check of 8 bytes
/// (test21); `data` and `data_end` spilled (`r10 - 8`, `r10 - 16`), the
/// filled `data_end` checked, then `lock *(u64 *)(r10 - 8) += 0xffffffff`
/// on the slot of `data`, its fill shifted right by 49 plus the filled
/// `data`, checked for 2 bytes before a 2-byte store of 1 (test22); the
/// frame round trip of `mark` masked by `0xffff`, plus 31, plus `data`,
/// checked with `0xffff - 1` more before an 8-byte store (test23); and the
/// frame round trip of `0xffffffff` masked by `0xff`, plus 64, plus `data`,
/// checked with `0x7fff - 1` more before an 8-byte store (test24).
/// `__success __retval(0)` for each but test23, which the source marks
/// `__failure __msg("invalid access to packet, off=31 size=8,
/// R5(id=3,off=31,r=0)")`, the offset `31 + 0xffff + 0xfffe` passing
/// `MAX_PACKET_OFF`; test20 to test24 carry `__flag(BPF_F_ANY_ALIGNMENT)`:
/// the kernel loads six programs and ends the load of test23.
const _: () = {
    // Slice extents bound positive stores; _wrap companions preserve the
    // original wrapping-pointer paths.
    #[inline(never)]
    fn test18_imm_pkt_ptr_1(packet: &mut [u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0: u64 = 8;
        let r0 = r2.wrapping_add(offset(r0));
        if r0 <= r3 && length >= 8 {
            store8(r2, 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn test18_imm_pkt_ptr_1_wrap(packet: &mut [u8]) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0: u64 = 8;
        let r0 = r2.wrapping_add(offset(r0));
        if r0 <= r3 {
            store8(r2, 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn test19_imm_pkt_ptr_2(packet: &mut [u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 && length >= 8 {
            let r4: u64 = 4;
            let r4 = r2.wrapping_add(offset(r4));
            store8(r4, 0, address(r4));
        }
        0
    }

    #[inline(never)]
    fn test19_imm_pkt_ptr_2_wrap(packet: &mut [u8]) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 {
            let r4: u64 = 4;
            let r4 = r2.wrapping_add(offset(r4));
            store8(r4, 0, address(r4));
        }
        0
    }

    #[inline(never)]
    fn test20_x_pkt_ptr_1(packet: &mut [u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        let slot = r0;
        let mut r0 = slot;
        r0 &= 0x7fff;
        let r4 = r2.wrapping_add(offset(r0));
        let r5 = r4;
        let r4 = r4.wrapping_add(0x7fff - 1);
        if r4 <= r3 && length >= 0x7fff + (0x7fff - 1) {
            store64(r5, 0, address(r4));
        }
        0
    }

    #[inline(never)]
    fn test20_x_pkt_ptr_1_wrap(packet: &mut [u8]) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        let slot = r0;
        let mut r0 = slot;
        r0 &= 0x7fff;
        let r4 = r2.wrapping_add(offset(r0));
        let r5 = r4;
        let r4 = r4.wrapping_add(0x7fff - 1);
        if r4 <= r3 {
            store64(r5, 0, address(r4));
        }
        0
    }

    #[inline(never)]
    fn test21_x_pkt_ptr_2(packet: &mut [u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 > r3 {
            return 0;
        }
        let r4 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        let slot = r4;
        let mut r4 = slot;
        r4 &= 0x7fff;
        let r4 = r2.wrapping_add(offset(r4));
        let r5 = r4;
        let r4 = r4.wrapping_add(0x7fff - 1);
        if r4 <= r3 && length >= 0x7fff + (0x7fff - 1) {
            store64(r5, 0, address(r4));
        }
        0
    }

    #[inline(never)]
    fn test21_x_pkt_ptr_2_wrap(packet: &mut [u8]) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 > r3 {
            return 0;
        }
        let r4 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        let slot = r4;
        let mut r4 = slot;
        r4 &= 0x7fff;
        let r4 = r2.wrapping_add(offset(r4));
        let r5 = r4;
        let r4 = r4.wrapping_add(0x7fff - 1);
        if r4 <= r3 {
            store64(r5, 0, address(r4));
        }
        0
    }

    #[inline(never)]
    fn test22_x_pkt_ptr_3(packet: &mut [u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        let slot_8 = AtomicU64::new(address(r2));
        let slot_16 = r3;
        let r3 = slot_16;
        if r0 > r3 || length < 8 {
            return 0;
        }
        let r2 = ptr::with_exposed_provenance_mut::<u8>(offset(
            slot_8.load(Relaxed),
        ));
        let r4 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        slot_8.fetch_add(r4, Relaxed);
        let mut r4 = slot_8.load(Relaxed);
        r4 >>= 49;
        let end = r4 + 2;
        let r4 = r2.wrapping_add(offset(r4));
        let r0 = r4.wrapping_add(2);
        if r0 > r3 || end > length as u64 {
            return 0;
        }
        let r2: u64 = 1;
        store16(r4, 0, r2);
        0
    }

    #[inline(never)]
    fn test22_x_pkt_ptr_3_wrap(packet: &mut [u8]) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        let slot_8 = AtomicU64::new(address(r2));
        let slot_16 = r3;
        let r3 = slot_16;
        if r0 > r3 {
            return 0;
        }
        let r2 = ptr::with_exposed_provenance_mut::<u8>(offset(
            slot_8.load(Relaxed),
        ));
        let r4 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        slot_8.fetch_add(r4, Relaxed);
        let mut r4 = slot_8.load(Relaxed);
        r4 >>= 49;
        let r4 = r2.wrapping_add(offset(r4));
        let r0 = r4.wrapping_add(2);
        if r0 > r3 {
            return 0;
        }
        let r2: u64 = 1;
        store16(r4, 0, r2);
        0
    }

    #[inline(never)]
    fn test23_x_pkt_ptr_4(context: &[u64; 24], packet: &mut [u8]) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        let slot = r0;
        let mut r0 = slot;
        r0 &= 0xffff;
        let r4 = r0;
        let mut r0: u64 = 31;
        r0 = r0.wrapping_add(r4);
        let r0 = r2.wrapping_add(offset(r0));
        let r5 = r0;
        let r0 = r0.wrapping_add(0xffff - 1);
        if r0 <= r3 {
            store64(r5, 0, address(r0));
        }
        0
    }

    #[inline(never)]
    fn test24_x_pkt_ptr_5(packet: &mut [u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        let slot = r0;
        let mut r0 = slot;
        r0 &= 0xff;
        let r4 = r0;
        let mut r0: u64 = 64;
        r0 = r0.wrapping_add(r4);
        let r0 = r2.wrapping_add(offset(r0));
        let r5 = r0;
        let r0 = r0.wrapping_add(0x7fff - 1);
        if r0 <= r3 && length >= 64 + 0xff + (0x7fff - 1) {
            store64(r5, 0, address(r0));
        }
        0
    }

    #[inline(never)]
    fn test24_x_pkt_ptr_5_wrap(packet: &mut [u8]) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
        let slot = r0;
        let mut r0 = slot;
        r0 &= 0xff;
        let r4 = r0;
        let mut r0: u64 = 64;
        r0 = r0.wrapping_add(r4);
        let r0 = r2.wrapping_add(offset(r0));
        let r5 = r0;
        let r0 = r0.wrapping_add(0x7fff - 1);
        if r0 <= r3 {
            store64(r5, 0, address(r0));
        }
        0
    }

    holds!(
        test18_imm_pkt_ptr_1,
        test19_imm_pkt_ptr_2,
        test20_x_pkt_ptr_1,
        test21_x_pkt_ptr_2,
        test22_x_pkt_ptr_3,
        test24_x_pkt_ptr_5     => [LinuxSafe, XDP]
    );
    breaks!(test23_x_pkt_ptr_4      => [LinuxSafe, XDP]);
    breaks!(
        test18_imm_pkt_ptr_1_wrap,
        test19_imm_pkt_ptr_2_wrap,
        test20_x_pkt_ptr_1_wrap,
        test21_x_pkt_ptr_2_wrap,
        test22_x_pkt_ptr_3_wrap,
        test24_x_pkt_ptr_5_wrap => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_direct_packet_access.c:630` to `:742`, "direct packet
/// access: test25 (marking on <, good access)" to "test29 (reg > pkt_end in
/// subprog)": with `r0 = data + 8`, a 1-byte load at `data` on the side
/// `r0 < data_end` (test25) and on the side `r0 >= data_end` (test26),
/// returning 0; on the side `data_end > r0` (test27) and on the side
/// `data_end <= r0` (test28), returning 1; and the local function
/// `reg_pkt_end_in_subprog__1` answers 1 where `data + 8 <= data_end` before
/// a 1-byte load at `data`. `__success __retval(0)`, `__failure
/// __msg("invalid access to packet")`, `__success __retval(1)`, `__failure
/// __msg("invalid access to packet")` and `__success __retval(0)`: the
/// kernel loads test25, test27 and test29 and ends the load of test26 and
/// test28.
#[allow(
    non_snake_case,
    reason = "the programs keep the names the kernel source gives them"
)]
const _: () = {
    #[inline(never)]
    fn test25_marking_on_good_access(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 < r3 && length >= 9 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn test25_marking_on_good_access_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 < r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn test26_marking_on_bad_access(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 >= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn test27_marking_on_good_access(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r3 > r0 && length >= 9 {
            let _r0 = load8(r2, 0);
        }
        1
    }

    #[inline(never)]
    fn test27_marking_on_good_access_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r3 > r0 {
            let _r0 = load8(r2, 0);
        }
        1
    }

    #[inline(never)]
    fn test28_marking_on_bad_access(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r3 <= r0 {
            let _r0 = load8(r2, 0);
        }
        1
    }

    #[inline(never)]
    fn reg_pkt_end_in_subprog__1(r2: *const u8, r3: *const u8) -> u64 {
        let r0 = 0;
        if r3 > r2 {
            return r0;
        }
        1
    }

    #[inline(never)]
    fn reg_pkt_end_in_subprog(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r6 = packet.start;
        let r2 = packet.end;
        let r3 = r6.wrapping_add(8);
        let r0 = reg_pkt_end_in_subprog__1(r2, r3);
        if r0 != 0 && length >= 8 {
            let _r0 = load8(r6, 0);
        }
        0
    }

    #[inline(never)]
    fn reg_pkt_end_in_subprog_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r6 = packet.start;
        let r2 = packet.end;
        let r3 = r6.wrapping_add(8);
        let r0 = reg_pkt_end_in_subprog__1(r2, r3);
        if r0 != 0 {
            let _r0 = load8(r6, 0);
        }
        0
    }

    holds!(
        test25_marking_on_good_access,
        test27_marking_on_good_access,
        reg_pkt_end_in_subprog,
        => [LinuxSafe, XDP]
    );
    breaks!(
        test25_marking_on_good_access_wrap,
        test27_marking_on_good_access_wrap,
        reg_pkt_end_in_subprog_wrap => [LinuxSafe, XDP]
    );
    breaks!(
        test26_marking_on_bad_access,
        test28_marking_on_bad_access,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_direct_packet_access.c:745`, `id_in_regsafe_bad_access`
/// ("direct packet access: test30 (check_id() in regsafe(), bad access)"):
/// `r7` and `r6` take `bpf_ktime_get_ns`, both at most 100; `r2 = data + r6
/// + 1` and `r3 = data + r7 + 1`, `r2` takes `r3` where `r6 == r7`, and past
/// the check `r3 <= data_end` a 1-byte load at `r2 - 1`. `__failure
/// __msg("invalid access to packet, off=0 size=1, R2")
/// __flag(BPF_F_TEST_STATE_FREQ)`: the kernel ends the load on the path
/// `r6 != r7`.
const _: () = {
    #[inline(never)]
    fn id_in_regsafe_bad_access(packet: &[u8], r7: u64, r6: u64) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r2 = packet.start;
        let mut r3 = packet.start;
        let r4 = packet.end;
        if r6 > 100 || r7 > 100 {
            return 0;
        }
        r2 = r2.wrapping_add(offset(r6));
        r2 = r2.wrapping_add(1);
        r3 = r3.wrapping_add(offset(r7));
        r3 = r3.wrapping_add(1);
        if r6 == r7 {
            r2 = r3;
        }
        if r3 <= r4 {
            let _r5 = load8(r2, -1);
        }
        0
    }

    breaks!(id_in_regsafe_bad_access      => [LinuxSafe, XDP]);
};

/// Readable-prefix operations from
/// `progs/verifier_direct_packet_access.c:804` to `:834`.
/// Each input slice spans the readable prefix; the `_wrap` companions
/// preserve the original pointer comparisons.
const _: () = {
    #[inline(never)]
    fn access_non_linear_test31(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 || length < 22 {
            return 1;
        }
        let _r0 = load8(r0, -1);
        0
    }

    #[inline(never)]
    fn access_non_linear_test31_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 {
            return 1;
        }
        let _r0 = load8(r0, -1);
        0
    }

    #[inline(never)]
    fn access_non_linear_test32(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 || length < 22 {
            return 1;
        }
        let _r0 = load8(r0, -1);
        0
    }

    #[inline(never)]
    fn access_non_linear_test32_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 {
            return 1;
        }
        let _r0 = load8(r0, -1);
        0
    }

    #[inline(never)]
    fn access_non_linear_test33(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 || length < 22 {
            return 1;
        }
        let _r0 = load8(r0, -1);
        0
    }

    #[inline(never)]
    fn access_non_linear_test33_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 {
            return 1;
        }
        let _r0 = load8(r0, -1);
        0
    }

    #[inline(never)]
    fn access_non_linear_test34(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 > r3 || length < 8 {
            return 1;
        }
        let _r0 = load8(r0, -1);
        0
    }

    #[inline(never)]
    fn access_non_linear_test34_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 > r3 {
            return 1;
        }
        let _r0 = load8(r0, -1);
        0
    }

    #[inline(never)]
    fn access_non_linear_test35(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 > r3 || length < 8 {
            return 1;
        }
        let _r0 = load8(r0, -1);
        0
    }

    #[inline(never)]
    fn access_non_linear_test35_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 > r3 {
            return 1;
        }
        let _r0 = load8(r0, -1);
        0
    }

    #[inline(never)]
    fn access_non_linear_test36(packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 > r3 || length < 8 {
            return 1;
        }
        let _r0 = load8(r0, -1);
        0
    }

    #[inline(never)]
    fn access_non_linear_test36_wrap(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 > r3 {
            return 1;
        }
        let _r0 = load8(r0, -1);
        0
    }

    holds!(
        access_non_linear_test31,
        access_non_linear_test32,
        access_non_linear_test33,
        access_non_linear_test34,
        access_non_linear_test35,
        access_non_linear_test36     => [LinuxSafe, XDP]
    );
    breaks!(
        access_non_linear_test31_wrap,
        access_non_linear_test32_wrap,
        access_non_linear_test33_wrap,
        access_non_linear_test34_wrap,
        access_non_linear_test35_wrap,
        access_non_linear_test36_wrap => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_direct_packet_access.c:862` to `:920`, "direct packet
/// access: pkt_range cleared after sub with known scalar" and "... after
/// add with known scalar": `r9 = data + 256` past `r9 >= data_end`, then `r9
/// -= 256` (or `r9 += -256`) and a 1-byte load at `r9` on the side `r9 <
/// data_end`. `__failure __msg("invalid access to packet")` (twice): the
/// kernel ends both loads, the comparison `r9 < data_end` marking a range
/// of 0 bytes on `r9`.
const _: () = {
    #[inline(never)]
    fn pkt_range_clear_after_sub(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r9 = packet.start;
        let r8 = packet.end;
        r9 = r9.wrapping_add(256);
        if r9 < r8 {
            return 0;
        }
        r9 = r9.wrapping_sub(256);
        if r9 >= r8 {
            return 0;
        }
        let _r0 = load8(r9, 0);
        0
    }

    #[inline(never)]
    fn pkt_range_clear_after_add(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r9 = packet.start;
        let r8 = packet.end;
        r9 = r9.wrapping_add(256);
        if r9 < r8 {
            return 0;
        }
        r9 = r9.wrapping_offset(-256);
        if r9 >= r8 {
            return 0;
        }
        let _r0 = load8(r9, 0);
        0
    }

    breaks!(
        pkt_range_clear_after_sub,
        pkt_range_clear_after_add     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_direct_packet_access.c:923` to `:1103`, the pointers of
/// one id ("direct packet access: 8-aligned offset, check p + 8, load 8
/// bytes at p", "... check p, load past it via p + 8", "... check p + 4,
/// 4-byte load at p + 2", "checked pointer minus non-negative unknown keeps
/// range", "no pruning of a path whose checks prove fewer bytes", "spilled
/// copy of checked pointer, load past range"): `r5 = data + (mark & 0x38)`
/// at most 48, `r6 = r5 + 8` and `r7 = r5 + 4`, with an 8-byte load at `r5`
/// past the check of `r6`, a 1-byte load at `r6 - 7` past the check of
/// `r5`, and a 4-byte load at `r6 - 6` past the check of `r7`; `r5 = data +
/// 40` checked, then `r5 -= (mark & 0x1f) + 8` and an 8-byte load at `r5`;
/// `r5 = data + (mark & 0xff)` checked for 8 bytes where `priority` is 0 and
/// for 7 bytes otherwise before an 8-byte load at `r5`; and `r5 = data +
/// (mark & 0xff)` spilled to `r10 - 8`, checked for 7 bytes, then a 1-byte
/// load at 7 through the fill. `__success __retval(0)
/// __flag(BPF_F_ANY_ALIGNMENT)`, `__failure __msg("invalid access to
/// packet, off=51 size=1")`, `__failure __msg("invalid access to packet,
/// off=52 size=4")`, `__success __retval(0) __flag(BPF_F_ANY_ALIGNMENT)`,
/// `__failure __msg("invalid access to packet, off=255 size=8")
/// __flag(BPF_F_ANY_ALIGNMENT) __flag(BPF_F_TEST_STATE_FREQ)` and
/// `__failure __msg("invalid access to packet, off=262 size=1,
/// R7(id={{[0-9]+}},off=262,r=262)")`: the kernel loads the first and the
/// fourth program and ends the load of the other four.
const _: () = {
    #[inline(never)]
    fn pkt_same_id_check_copy_load_base(
        context: &[u64; 24],
        packet: &[u8],
    ) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        r4 &= 0x38;
        if r4 > 50 {
            return 0;
        }
        let r5 = r2.wrapping_add(offset(r4));
        let r6 = r5.wrapping_add(8);
        if r6 <= r3 && offset(r4) + 8 <= length {
            let _r0 = load64(r5, 0);
        }
        0
    }

    #[inline(never)]
    fn pkt_same_id_check_copy_load_base_wrap(
        context: &[u64; 24],
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        r4 &= 0x38;
        if r4 > 50 {
            return 0;
        }
        let r5 = r2.wrapping_add(offset(r4));
        let r6 = r5.wrapping_add(8);
        if r6 <= r3 {
            let _r0 = load64(r5, 0);
        }
        0
    }

    #[inline(never)]
    fn pkt_same_id_check_base_load_via_copy(
        context: &[u64; 24],
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        r4 &= 0x38;
        if r4 > 50 {
            return 0;
        }
        let r5 = r2.wrapping_add(offset(r4));
        let r6 = r5.wrapping_add(8);
        if r5 <= r3 {
            let _r0 = load8(r6, -7);
        }
        0
    }

    #[inline(never)]
    fn pkt_same_id_check_base_4_load_via_copy(
        context: &[u64; 24],
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        r4 &= 0x38;
        if r4 > 50 {
            return 0;
        }
        let r5 = r2.wrapping_add(offset(r4));
        let r6 = r5.wrapping_add(8);
        let r7 = r5.wrapping_add(4);
        if r7 <= r3 {
            let _r0 = load32(r6, -6);
        }
        0
    }

    #[inline(never)]
    fn pkt_sub_unknown_keeps_range(context: &[u64; 24], packet: &[u8]) -> u64 {
        let length = packet.len();
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        r4 &= 0x1f;
        r4 = r4.wrapping_add(8);
        let mut r5 = r2.wrapping_add(40);
        if r5 <= r3 && length >= 40 {
            r5 = r5.wrapping_sub(offset(r4));
            let _r0 = load64(r5, 0);
        }
        0
    }

    #[inline(never)]
    fn pkt_sub_unknown_keeps_range_wrap(
        context: &[u64; 24],
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        r4 &= 0x1f;
        r4 = r4.wrapping_add(8);
        let mut r5 = r2.wrapping_add(40);
        if r5 <= r3 {
            r5 = r5.wrapping_sub(offset(r4));
            let _r0 = load64(r5, 0);
        }
        0
    }

    #[inline(never)]
    fn pkt_same_id_pruning(context: &[u64; 24], packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        let r0 = load32(ptr::from_ref(context).cast::<u8>(), 32);
        r4 &= 0xff;
        let r5 = r2.wrapping_add(offset(r4));
        if r0 == 0 {
            let r6 = r5.wrapping_add(8);
            if r6 > r3 {
                return 0;
            }
        } else {
            if r5 > r3 {
                return 0;
            }
            let r6 = r5.wrapping_add(7);
            if r6 > r3 {
                return 0;
            }
        }
        let _r0 = load64(r5, 0);
        0
    }

    #[inline(never)]
    fn pkt_spilled_copy_gets_range(context: &[u64; 24], packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(ptr::from_ref(context).cast::<u8>(), 8);
        r4 &= 0xff;
        let r5 = r2.wrapping_add(offset(r4));
        let slot = r5;
        if r5 > r3 {
            return 0;
        }
        let r6 = r5.wrapping_add(7);
        if r6 > r3 {
            return 0;
        }
        let r7 = slot;
        let _r0 = load8(r7, 7);
        0
    }

    holds!(
        pkt_same_id_check_copy_load_base,
        pkt_sub_unknown_keeps_range     => [LinuxSafe, XDP]
    );
    breaks!(
        pkt_same_id_check_base_load_via_copy,
        pkt_same_id_check_base_4_load_via_copy,
        pkt_same_id_pruning,
        pkt_spilled_copy_gets_range     => [LinuxSafe, XDP]
    );
    breaks!(
        pkt_same_id_check_copy_load_base_wrap,
        pkt_sub_unknown_keeps_range_wrap => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_xdp_direct_packet_access.c:8` and `:29`, "XDP pkt read,
/// pkt_end mangling, bad access 1" and "... bad access 2": `data_end += 8`
/// and `data_end -= 8` before the check of `data + 8` against it and an
/// 8-byte load at `data`. `__failure __msg("R3 pointer arithmetic on
/// pkt_end")` (twice): the kernel ends both loads.
const _: () = {
    #[inline(never)]
    fn end_mangling_bad_access_1(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let mut r3 = packet.end;
        let r1 = r2.wrapping_add(8);
        r3 = r3.wrapping_add(8);
        if r1 <= r3 {
            let _r0 = load64(r1, -8);
        }
        0
    }

    #[inline(never)]
    fn end_mangling_bad_access_2(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let mut r3 = packet.end;
        let r1 = r2.wrapping_add(8);
        r3 = r3.wrapping_sub(8);
        if r1 <= r3 {
            let _r0 = load64(r1, -8);
        }
        0
    }

    breaks!(
        end_mangling_bad_access_1,
        end_mangling_bad_access_2     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_xdp_direct_packet_access.c:1722`,
/// `pkt_regsafe_class_displacement` ("XDP pkt regsafe preserves packet
/// pointer class displacement"): `r4 = rx_queue_index & 15` (16 of `struct
/// xdp_md`); where `ingress_ifindex` (12) is 0, `r2 = data + r4` and `r3 = r2
/// + 8`; otherwise `r2 = data + (r4 & 3) + 8` and `r3 = r2`; past the check
/// `r3 <= data_end`, an 8-byte load at `r2`. `__failure __msg("R2 min value
/// is outside of the allowed memory range") __flag(BPF_F_ANY_ALIGNMENT)
/// __flag(BPF_F_TEST_STATE_FREQ)`: the kernel ends the load on the second
/// path.
const _: () = {
    #[inline(never)]
    fn pkt_regsafe_class_displacement(
        context: &[u32; 6],
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r8 = packet.end;
        let r9 = packet.start;
        let mut r4 = load32(ptr::from_ref(context).cast::<u8>(), 16);
        r4 &= 15;
        let r0 = load32(ptr::from_ref(context).cast::<u8>(), 12);
        let r2;
        let r3;
        if r0 == 0 {
            r2 = r9.wrapping_add(offset(r4));
            r3 = r2.wrapping_add(8);
        } else {
            r4 &= 3;
            r4 = r4.wrapping_add(8);
            r2 = r9.wrapping_add(offset(r4));
            r3 = r2;
        }
        if r3 <= r8 {
            let _r0 = load64(r2, 0);
        }
        0
    }

    breaks!(pkt_regsafe_class_displacement      => [LinuxSafe, XDP]);
};

/// `progs/verifier_meta_access.c:8` to `:134`, "meta access, test1" to
/// "test6": `data_meta + 8` checked against `data` before a 1-byte load at
/// `data_meta`; the same check before a 1-byte load at `data_meta - 8`;
/// `data_meta + 8` checked against `data_end`; `data + 8` checked against
/// `data_end` before a 1-byte load at `data_meta`; past the check of
/// `data_meta + 8` against `data`, `bpf_xdp_adjust_meta(ctx, -8)` before a
/// 1-byte load through `r3`, which the call leaves unwritten; and
/// `data_meta + 8` checked against `data + 8`. `__success __retval(0)`,
/// `__failure __msg("R0 min value is negative")`, `__failure
/// __msg("invalid access to packet")` (twice), `__failure __msg("R3
/// !read_ok")` and `__failure __msg("invalid access to packet")`: the
/// kernel loads test1 and ends the load of the other five.
const _: () = {
    #[inline(never)]
    fn meta_access_test1(buffer: &[u8], meta: usize) -> u64 {
        let r2 = buffer.as_ptr();
        let split = meta.min(buffer.len());
        if split >= (1usize << 29) {
            return 0;
        }
        let r3 = r2.wrapping_add(split);
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 && split >= 8 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test1_wrap(buffer: &[u8], meta: usize) -> u64 {
        let r2 = buffer.as_ptr();
        let r3 = r2.wrapping_add(meta.min(buffer.len()));
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test2(buffer: &[u8], meta: usize) -> u64 {
        let r2 = buffer.as_ptr();
        let r3 = r2.wrapping_add(meta.min(buffer.len()));
        let r0 = r2.wrapping_sub(8);
        let r4 = r2.wrapping_add(8);
        if r4 <= r3 {
            let _r0 = load8(r0, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test3(buffer: &[u8]) -> u64 {
        let r2 = buffer.as_ptr();
        let r3 = buffer.as_ptr_range().end;
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test4(buffer: &[u8], meta: usize) -> u64 {
        let r2 = buffer.as_ptr();
        let r3 = buffer.as_ptr_range().end;
        let r4 = r2.wrapping_add(meta.min(buffer.len()));
        let r0 = r4.wrapping_add(8);
        if r0 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test6(buffer: &[u8], meta: usize) -> u64 {
        let r2 = buffer.as_ptr();
        let r3 = r2.wrapping_add(meta.min(buffer.len()));
        let r0 = r3.wrapping_add(8);
        let r4 = r2.wrapping_add(8);
        if r4 <= r0 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    holds!(meta_access_test1      => [LinuxSafe, XDP]);
    breaks!(
        meta_access_test2,
        meta_access_test3,
        meta_access_test4,
        meta_access_test6     => [LinuxSafe, XDP]
    );
    breaks!(
        meta_access_test1_wrap => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_meta_access.c:137` to `:306`, "meta access, test7" to
/// "test12" and "meta access, 8-aligned offset, check p, load a byte at p +
/// 1 via p + 8": `data_meta + 8` checked against `data` before a 1-byte load
/// at `data_meta` (`data + 8` computed beside it); `data_meta + 0xFFFF` and
/// `data_meta + 0xFFFF + 1` checked against `data` before the same load; the
/// frame slot 42 takes `lock *(u64 *)(r10 - 8) += 24` and its fill, at most
/// 100, moves `data` (test10) or `data_meta` (test11) before the check of
/// `data_meta + 8` against the moved `data`, or of the moved `data_meta + 8`
/// against `data`, and a 1-byte load at `data_meta`, or at the moved
/// `data_meta`; `data + 16` checked against `data_end` and `data_meta + 16`
/// against `data` before 1-byte loads at `data` and at `data_meta`; and
/// `r5 = data_meta + (bpf_get_prandom_u32() & 0x38)`, at most 48, checked
/// against `data` before a 1-byte load at `r5 + 8 - 7`. `__success
/// __retval(0)` (twice), `__failure __msg("invalid access to packet")`
/// (twice), `__success __retval(0)` (twice) and `__failure __msg("invalid
/// access to packet, off=51 size=1")`: the kernel loads test7, test8,
/// test11 and test12 and ends the load of test9, test10 and the last one.
const _: () = {
    #[inline(never)]
    fn meta_access_test7(buffer: &[u8], meta: usize) -> u64 {
        let r2 = buffer.as_ptr();
        let split = meta.min(buffer.len());
        if split >= (1usize << 29) - 8 {
            return 0;
        }
        let r3 = r2.wrapping_add(split);
        let _r0 = r3.wrapping_add(8);
        let r4 = r2.wrapping_add(8);
        if r4 <= r3 && split >= 8 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test7_wrap(buffer: &[u8], meta: usize) -> u64 {
        let r2 = buffer.as_ptr();
        let r3 = r2.wrapping_add(meta.min(buffer.len()));
        let _r0 = r3.wrapping_add(8);
        let r4 = r2.wrapping_add(8);
        if r4 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test8(buffer: &[u8], meta: usize) -> u64 {
        let r2 = buffer.as_ptr();
        let split = meta.min(buffer.len());
        if split >= (1usize << 29) {
            return 0;
        }
        let r3 = r2.wrapping_add(split);
        let r4 = r2.wrapping_add(0xFFFF);
        if r4 <= r3 && split >= 0xffff {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test8_wrap(buffer: &[u8], meta: usize) -> u64 {
        let r2 = buffer.as_ptr();
        let r3 = r2.wrapping_add(meta.min(buffer.len()));
        let r4 = r2.wrapping_add(0xFFFF);
        if r4 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test9(buffer: &[u8], meta: usize) -> u64 {
        let r2 = buffer.as_ptr();
        let r3 = r2.wrapping_add(meta.min(buffer.len()));
        let mut r4 = r2.wrapping_add(0xFFFF);
        r4 = r4.wrapping_add(1);
        if r4 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test10(buffer: &[u8], meta: usize) -> u64 {
        let r2 = buffer.as_ptr();
        let mut r3 = r2.wrapping_add(meta.min(buffer.len()));
        let _r4 = buffer.as_ptr_range().end;
        let r5: u64 = 42;
        let r6: u64 = 24;
        let slot = AtomicU64::new(r5);
        slot.fetch_add(r6, Relaxed);
        let r5 = slot.load(Relaxed);
        if r5 > 100 {
            return 0;
        }
        r3 = r3.wrapping_add(offset(r5));
        let r5 = r3;
        let r6 = r2.wrapping_add(8);
        if r6 <= r5 {
            let _r2 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test11(buffer: &[u8], meta: usize) -> u64 {
        let mut r2 = buffer.as_ptr();
        let split = meta.min(buffer.len());
        if split >= (1usize << 29) {
            return 0;
        }
        let r3 = r2.wrapping_add(split);
        let r5: u64 = 42;
        let r6: u64 = 24;
        let slot = AtomicU64::new(r5);
        slot.fetch_add(r6, Relaxed);
        let r5 = slot.load(Relaxed);
        if r5 > 100 {
            return 0;
        }
        let end = offset(r5) + 8;
        r2 = r2.wrapping_add(offset(r5));
        let r5 = r2;
        let r6 = r2.wrapping_add(8);
        if r6 <= r3 && end <= split {
            let _r5 = load8(r5, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test11_wrap(buffer: &[u8], meta: usize) -> u64 {
        let mut r2 = buffer.as_ptr();
        let r3 = r2.wrapping_add(meta.min(buffer.len()));
        let r5: u64 = 42;
        let r6: u64 = 24;
        let slot = AtomicU64::new(r5);
        slot.fetch_add(r6, Relaxed);
        let r5 = slot.load(Relaxed);
        if r5 > 100 {
            return 0;
        }
        r2 = r2.wrapping_add(offset(r5));
        let r5 = r2;
        let r6 = r2.wrapping_add(8);
        if r6 <= r3 {
            let _r5 = load8(r5, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test12(buffer: &[u8], meta: usize) -> u64 {
        let length = buffer.len();
        let split = meta.min(length);
        if length >= (1usize << 29) || split >= (1usize << 29) - 16 {
            return 0;
        }
        let r2 = buffer.as_ptr();
        let r3 = r2.wrapping_add(split);
        let r4 = buffer.as_ptr_range().end;
        let r5 = r3.wrapping_add(16);
        if r5 > r4 || length - split < 16 {
            return 0;
        }
        let _r0 = load8(r3, 0);
        let r5 = r2.wrapping_add(16);
        if r5 > r3 || split < 16 {
            return 0;
        }
        let _r0 = load8(r2, 0);
        0
    }

    #[inline(never)]
    fn meta_access_test12_wrap(buffer: &[u8], meta: usize) -> u64 {
        let r2 = buffer.as_ptr();
        let r3 = r2.wrapping_add(meta.min(buffer.len()));
        let r4 = buffer.as_ptr_range().end;
        let r5 = r3.wrapping_add(16);
        if r5 > r4 {
            return 0;
        }
        let _r0 = load8(r3, 0);
        let r5 = r2.wrapping_add(16);
        if r5 > r3 {
            return 0;
        }
        let _r0 = load8(r2, 0);
        0
    }

    #[inline(never)]
    fn meta_access_check_base_load_via_copy(
        buffer: &[u8],
        meta: usize,
        r0: u64,
    ) -> u64 {
        let mut r4 = r0;
        r4 &= 0x38;
        if r4 > 50 {
            return 0;
        }
        let r2 = buffer.as_ptr();
        let r3 = r2.wrapping_add(meta.min(buffer.len()));
        let r5 = r2.wrapping_add(offset(r4));
        let r6 = r5.wrapping_add(8);
        if r5 <= r3 {
            let _r0 = load8(r6, -7);
        }
        0
    }

    holds!(
        meta_access_test7,
        meta_access_test8,
        meta_access_test11,
        meta_access_test12     => [LinuxSafe, XDP]
    );
    breaks!(
        meta_access_test9,
        meta_access_test10,
        meta_access_check_base_load_via_copy     => [LinuxSafe, XDP]
    );
    breaks!(
        meta_access_test7_wrap,
        meta_access_test8_wrap,
        meta_access_test11_wrap,
        meta_access_test12_wrap => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_xdp.c:16` and `:32`, "XDP, using ifindex from netdev" and
/// "XDP, using xdp_store_bytes from RO map": `r0 = 1` where
/// `ingress_ifindex` (12 of `struct xdp_md`) is 1 and above, 0 otherwise;
/// and the 8-byte value the lookup of key 0 in the read-only array
/// `map_array_ro` answers goes to `bpf_xdp_store_bytes(ctx, 0, value, 8)`,
/// whose answer the program returns. `__success __retval(1)` and `__success
/// __retval(0)`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn xdp_using_ifindex_from_netdev(context: &[u32; 6]) -> u64 {
        let mut r0: u64 = 0;
        let r2 = load32(ptr::from_ref(context).cast::<u8>(), 12);
        if r2 >= 1 {
            r0 = 1;
        }
        r0
    }

    holds!(
        xdp_using_ifindex_from_netdev     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_ld_ind.c:9`.
const _: () = {
    #[inline(never)]
    fn ind_check_calling_conv_r1(packet: &[u8]) -> u64 {
        let r1: u64 = 1;
        let off = low32(r1).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r2(packet: &[u8]) -> u64 {
        let r2: u64 = 1;
        let off = low32(r2).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r3(packet: &[u8]) -> u64 {
        let r3: u64 = 1;
        let off = low32(r3).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r4(packet: &[u8]) -> u64 {
        let r4: u64 = 1;
        let off = low32(r4).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r5(packet: &[u8]) -> u64 {
        let r5: u64 = 1;
        let off = low32(r5).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r7(packet: &[u8]) -> u64 {
        let r7: u64 = 1;
        let off = low32(r7).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        r7
    }

    holds!(
        ind_check_calling_conv_r7     => [LinuxSafe, XDP]
    );
    breaks!(
        ind_check_calling_conv_r1,
        ind_check_calling_conv_r2,
        ind_check_calling_conv_r3,
        ind_check_calling_conv_r4,
        ind_check_calling_conv_r5     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ld_ind.c:116` to `:194`, the local functions
/// `ldabs_subprog` (a 4-byte `LD_ABS` at 0) and `ldind_subprog` (a 4-byte
/// `LD_IND` at `r7 + 0`, `r7 = 0`) that return 1 past the load and 0 from
/// the exit the load carries: "ld_abs: subprog early exit on ld_abs
/// failure" and "ld_ind: subprog early exit on ld_ind failure" read `r9`
/// where the call answers 0, and "ld_abs: subprog with both paths safe" and
/// "ld_ind: subprog with both paths safe" return 0 past the call.
/// `__failure __msg("R9 !read_ok")` (twice) and `__success` (twice): the
/// kernel ends the load of the first two programs and loads the other two.
const _: () = {
    #[inline(never)]
    fn ldabs_subprog(packet: &[u8]) -> u64 {
        let Some(_r0) = legacy_load::<4>(packet, 0) else {
            return 0;
        };
        1
    }

    #[inline(never)]
    fn ldind_subprog(packet: &[u8]) -> u64 {
        let r7: u64 = 0;
        let off = low32(r7).cast_signed().wrapping_add(0);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        1
    }

    #[inline(never)]
    fn ld_abs_subprog_early_exit(packet: &[u8]) -> u64 {
        let r0 = ldabs_subprog(packet);
        if r0 == 0 {
            let _r0 = ended();
        }
        0
    }

    #[inline(never)]
    fn ld_ind_subprog_early_exit(packet: &[u8]) -> u64 {
        let r0 = ldind_subprog(packet);
        if r0 == 0 {
            let _r0 = ended();
        }
        0
    }

    #[inline(never)]
    fn ld_abs_subprog_both_paths_safe(packet: &[u8]) -> u64 {
        let _r0 = ldabs_subprog(packet);
        0
    }

    #[inline(never)]
    fn ld_ind_subprog_both_paths_safe(packet: &[u8]) -> u64 {
        let _r0 = ldind_subprog(packet);
        0
    }

    holds!(
        ld_abs_subprog_both_paths_safe,
        ld_ind_subprog_both_paths_safe     => [LinuxSafe, XDP]
    );
    breaks!(
        ld_abs_subprog_early_exit,
        ld_ind_subprog_early_exit     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_ld_ind.c:197`.
const _: () = {
    #[inline(never)]
    extern "C" fn ld_abs_callback(_r1: u64, r2: *mut u8) -> i64 {
        let _r6 = load64(r2, 0);
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn ld_abs_callback_reject(skb: &[u64; 24]) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut skb = skb;
        bpf_loop(1, ld_abs_callback, ptr::from_mut(&mut skb).cast(), 0);
        0
    }

    #[inline(never)]
    fn ld_ind_callback_subprog() -> u64 {
        let _r7: u64 = 0;
        let _r0 = ended();
        0
    }

    #[inline(never)]
    extern "C" fn ld_ind_callback(_r1: u64, r2: *mut u8) -> i64 {
        let _r1 = load64(r2, 0);
        ld_ind_callback_subprog().cast_signed()
    }

    #[inline(never)]
    fn ld_ind_callback_subprog_reject(skb: &[u64; 24]) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut skb = skb;
        bpf_loop(1, ld_ind_callback, ptr::from_mut(&mut skb).cast(), 0);
        0
    }

    breaks!(
        ld_abs_callback_reject,
        ld_ind_callback_subprog_reject     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_ld_ind.c:252`.
const _: () = {
    #[inline(never)]
    fn ld_ind_global_static(skb: *const [u64; 24], packet: &[u8]) -> u64 {
        let r7: u64 = 0;
        let off = low32(r7).cast_signed().wrapping_add(0);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        load32(skb.cast::<u8>(), 8)
    }

    #[inline(never)]
    fn ld_ind_global(skb: *const [u64; 24], packet: &[u8]) -> u64 {
        global();
        ld_ind_global_static(skb, packet)
    }

    #[inline(never)]
    fn ld_ind_global_subprog_ok(skb: &[u64; 24], packet: &[u8]) -> u64 {
        ld_ind_global(ptr::from_ref(skb), packet)
    }

    holds!(ld_ind_global_subprog_ok      => [LinuxSafe, XDP]);
};

/// `progs/verifier_ld_ind.c:297` to `:348`, "ld_abs: reject void return
/// subprog" and "ld_ind: reject void return subprog": the main program
/// calls `ldabs_void_subprog` (a 4-byte `LD_ABS` at 0) or
/// `ldind_void_subprog` (a 4-byte `LD_IND` at `r7 + 0`), local functions
/// whose BTF returns `void`, and returns 0. `__failure __msg("LD_ABS is
/// only allowed in functions that return 'int'")` (twice): the kernel ends
/// the load of both programs.
const _: () = {
    #[inline(never)]
    fn ldabs_void_subprog() -> u64 {
        let _r0 = ended();
        1
    }

    #[inline(never)]
    fn ldind_void_subprog() -> u64 {
        let _r7: u64 = 0;
        let _r0 = ended();
        1
    }

    #[inline(never)]
    fn ld_abs_void_subprog_reject() -> u64 {
        let _r0 = ldabs_void_subprog();
        0
    }

    #[inline(never)]
    fn ld_ind_void_subprog_reject() -> u64 {
        let _r0 = ldind_void_subprog();
        0
    }

    breaks!(
        ld_abs_void_subprog_reject,
        ld_ind_void_subprog_reject     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `verifier/ld_abs.c:1`.
const _: () = {
    #[inline(never)]
    fn ld_abs_check_calling_conv_r1(packet: &[u8]) -> u64 {
        let _r1: u64 = 0;
        let Some(_r0) = legacy_load::<4>(packet, -0x200000) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ld_abs_check_calling_conv_r2(packet: &[u8]) -> u64 {
        let _r2: u64 = 0;
        let Some(_r0) = legacy_load::<4>(packet, -0x200000) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ld_abs_check_calling_conv_r3(packet: &[u8]) -> u64 {
        let _r3: u64 = 0;
        let Some(_r0) = legacy_load::<4>(packet, -0x200000) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ld_abs_check_calling_conv_r4(packet: &[u8]) -> u64 {
        let _r4: u64 = 0;
        let Some(_r0) = legacy_load::<4>(packet, -0x200000) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ld_abs_check_calling_conv_r5(packet: &[u8]) -> u64 {
        let _r5: u64 = 0;
        let Some(_r0) = legacy_load::<4>(packet, -0x200000) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ld_abs_check_calling_conv_r7(packet: &[u8]) -> u64 {
        let r7: u64 = 0;
        let Some(_r0) = legacy_load::<4>(packet, -0x200000) else {
            return 0;
        };
        r7
    }

    holds!(ld_abs_check_calling_conv_r7      => [LinuxSafe, XDP]);
    breaks!(
        ld_abs_check_calling_conv_r1,
        ld_abs_check_calling_conv_r2,
        ld_abs_check_calling_conv_r3,
        ld_abs_check_calling_conv_r4,
        ld_abs_check_calling_conv_r5     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `verifier/ld_abs.c:73`.
const _: () = {
    #[inline(never)]
    fn ld_abs_invalid_op_1(context: &[u64; 24]) -> u64 {
        const PROGRAM: [u64; 5] = [
            instruction(0x18, 1, 2, 0, 0),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0xbf, 6, 1, 0, 0),
            instruction(0x38, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        // SAFETY: the borrowed array holds 192 initialized bytes.
        let bytes =
            unsafe { &*core::ptr::from_ref(context).cast::<[u8; 192]>() };
        execute_with::<0, 5, 192>(&PROGRAM, 0, bytes)
    }

    #[inline(never)]
    fn ld_abs_invalid_op_2(context: &[u64; 24]) -> u64 {
        const PROGRAM: [u64; 6] = [
            instruction(0x18, 1, 2, 0, 0),
            instruction(0x00, 0, 0, 0, 0),
            instruction(0xb4, 0, 0, 0, 256),
            instruction(0xbf, 6, 1, 0, 0),
            instruction(0x58, 0, 0, 0, 0),
            instruction(0x95, 0, 0, 0, 0),
        ];
        // SAFETY: the borrowed array holds 192 initialized bytes.
        let bytes =
            unsafe { &*core::ptr::from_ref(context).cast::<[u8; 192]>() };
        execute_with::<0, 6, 192>(&PROGRAM, 0, bytes)
    }
    breaks!(ld_abs_invalid_op_1, ld_abs_invalid_op_2      => [LinuxSafe, XDP]);
};

/// `verifier/ld_abs.c:120` to `:237`, "ld_abs: nmap reduced" and "ld_abs:
/// div + abs, test 1" to "test 4", each `BPF_PROG_TYPE_SCHED_CLS`: the
/// `nmap` filter loads 2 bytes at 12 twice against `0x806`, moves `w0 = 18`
/// through the frame slot `r10 - 64` into `r7` for a 4-byte `LD_IND` at `r7
/// + 14`, compares the answer, round-tripped through `r10 - 60`, with
/// `280971478` (`r10 - 56`), loads 2 bytes at 12 once more, moves `w0 = 22`
/// through `r10 - 56` for a 2-byte `LD_IND` at `r7 + 14` and compares the
/// answer (`r10 - 52`) with `17366` (`r10 - 48`), returning 256 where every
/// comparison matches and 0 otherwise; the `div + abs` programs divide the
/// byte at 3 by `w2 = 2` into `r8`, add the byte at 4 (test 1) or at 128
/// (test 2) and return the byte at `r8 - 70` (`LD_IND`), and divide the
/// byte at 3 (test 3) or at 256 (test 4) by `w7 = 0`. `.result = ACCEPT`
/// with `.retval = 256`, `10`, `0`, `0` and `0`: the kernel loads the five
/// programs.
const _: () = {
    #[inline(never)]
    fn ld_abs_nmap_reduced(packet: &[u8]) -> u64 {
        let mut frame = [0_u8; 64];
        let r10 = frame.as_mut_ptr().wrapping_add(64);
        let Some(r0) = legacy_load::<2>(packet, 12) else {
            return 0;
        };
        if r0 != 0x806 {
            return 0;
        }
        let Some(r0) = legacy_load::<2>(packet, 12) else {
            return 0;
        };
        if r0 != 0x806 {
            return 0;
        }
        let r0: u64 = 18;
        store32(r10, -64, r0);
        let r7 = load32(r10, -64);
        let off = low32(r7).cast_signed().wrapping_add(14);
        let Some(r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        store32(r10, -60, r0);
        let r0: u64 = 280971478;
        store32(r10, -56, r0);
        let r7 = load32(r10, -56);
        let r0 = load32(r10, -60);
        let r0 = u64::from(low32(r0).wrapping_sub(low32(r7)));
        if r0 != 0 {
            return 0;
        }
        let Some(r0) = legacy_load::<2>(packet, 12) else {
            return 0;
        };
        if r0 != 0x806 {
            return 0;
        }
        let r0: u64 = 22;
        store32(r10, -56, r0);
        let r7 = load32(r10, -56);
        let off = low32(r7).cast_signed().wrapping_add(14);
        let Some(r0) = legacy_load::<2>(packet, off) else {
            return 0;
        };
        store32(r10, -52, r0);
        let r0: u64 = 17366;
        store32(r10, -48, r0);
        let r7 = load32(r10, -48);
        let r0 = load32(r10, -52);
        let r0 = u64::from(low32(r0).wrapping_sub(low32(r7)));
        if r0 != 0 {
            return 0;
        }
        256
    }

    #[inline(never)]
    fn ld_abs_div_abs_test_1(packet: &[u8]) -> u64 {
        let Some(r0) = legacy_load::<1>(packet, 3) else {
            return 0;
        };
        let r2: u64 = 2;
        let r0 = u64::from(div32(low32(r0), low32(r2)));
        let mut r8 = r0;
        let Some(r0) = legacy_load::<1>(packet, 4) else {
            return 0;
        };
        r8 = r8.wrapping_add(r0);
        let off = low32(r8).cast_signed().wrapping_add(-70);
        let Some(r0) = legacy_load::<1>(packet, off) else {
            return 0;
        };
        r0
    }

    #[inline(never)]
    fn ld_abs_div_abs_test_2(packet: &[u8]) -> u64 {
        let Some(r0) = legacy_load::<1>(packet, 3) else {
            return 0;
        };
        let r2: u64 = 2;
        let r0 = u64::from(div32(low32(r0), low32(r2)));
        let mut r8 = r0;
        let Some(r0) = legacy_load::<1>(packet, 128) else {
            return 0;
        };
        r8 = r8.wrapping_add(r0);
        let off = low32(r8).cast_signed().wrapping_add(-70);
        let Some(r0) = legacy_load::<1>(packet, off) else {
            return 0;
        };
        r0
    }

    #[inline(never)]
    fn ld_abs_div_abs_test_3(packet: &[u8]) -> u64 {
        let r7: u64 = 0;
        let Some(r0) = legacy_load::<1>(packet, 3) else {
            return 0;
        };
        u64::from(div32(low32(r0), low32(r7)))
    }

    #[inline(never)]
    fn ld_abs_div_abs_test_4(packet: &[u8]) -> u64 {
        let r7: u64 = 0;
        let Some(r0) = legacy_load::<1>(packet, 256) else {
            return 0;
        };
        u64::from(div32(low32(r0), low32(r7)))
    }

    holds!(
        ld_abs_nmap_reduced,
        ld_abs_div_abs_test_1,
        ld_abs_div_abs_test_2,
        ld_abs_div_abs_test_3,
        ld_abs_div_abs_test_4     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `verifier/ld_abs.c:238`.
const _: () = {
    #[inline(never)]
    #[allow(unused_assignments)]
    fn ld_abs_jump_around_ld_abs(packet: &[u8]) -> u64 {
        let Some(mut r0) = legacy_load::<1>(packet, 0) else {
            return 0;
        };
        if r0 != 10 {
            rept!([1 0 1 0 0 0 1 0 0 1 0 0 1]
                let Some(byte) = legacy_load::<1>(packet, 1) else {
                    return 0;
                };
                r0 = byte;
            );
        }
        r0
    }

    holds!(
        ld_abs_jump_around_ld_abs     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from
/// `progs/verifier_helper_packet_access.c:259`.
const _: () = {
    #[inline(never)]
    fn packet_test13_cls_helper_ok(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r6 = packet.start;
        let r7 = packet.end;
        r6 = r6.wrapping_add(1);
        let r1 = r6.wrapping_add(7);
        if r1 <= r7 {
            let r1 = r6;
            let r2: u64 = 4;
            let r3: u64 = 0;
            let r4: u64 = 0;
            let r5: u64 = 0;
            bpf_csum_diff(
                r1,
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
                u64::from(low32(r4)),
                u64::from(low32(r5)),
            );
        }
        0
    }

    #[inline(never)]
    fn test14_cls_helper_ok_sub(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r6 = packet.start;
        let r7 = packet.end;
        r6 = r6.wrapping_add(1);
        let mut r1 = r6.wrapping_add(7);
        if r1 <= r7 {
            r1 = r1.wrapping_sub(4);
            let r2: u64 = 4;
            let r3: u64 = 0;
            let r4: u64 = 0;
            let r5: u64 = 0;
            bpf_csum_diff(
                r1,
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
                u64::from(low32(r4)),
                u64::from(low32(r5)),
            );
        }
        0
    }

    #[inline(never)]
    fn test15_cls_helper_fail_sub(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r6 = packet.start;
        let r7 = packet.end;
        r6 = r6.wrapping_add(1);
        let mut r1 = r6.wrapping_add(7);
        if r1 <= r7 {
            r1 = r1.wrapping_sub(12);
            let r2: u64 = 4;
            let r3: u64 = 0;
            let r4: u64 = 0;
            let r5: u64 = 0;
            bpf_csum_diff(
                r1,
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
                u64::from(low32(r4)),
                u64::from(low32(r5)),
            );
        }
        0
    }

    #[inline(never)]
    fn cls_helper_fail_range_1(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r6 = packet.start;
        let r7 = packet.end;
        r6 = r6.wrapping_add(1);
        let r1 = r6.wrapping_add(7);
        if r1 <= r7 {
            let r1 = r6;
            let r2: u64 = 8;
            let r3: u64 = 0;
            let r4: u64 = 0;
            let r5: u64 = 0;
            bpf_csum_diff(
                r1,
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
                u64::from(low32(r4)),
                u64::from(low32(r5)),
            );
        }
        0
    }

    #[inline(never)]
    fn cls_helper_fail_range_2(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r6 = packet.start;
        let r7 = packet.end;
        r6 = r6.wrapping_add(1);
        let r1 = r6.wrapping_add(7);
        if r1 <= r7 {
            let r1 = r6;
            let r2: u64 = (-9_i64).cast_unsigned();
            let r3: u64 = 0;
            let r4: u64 = 0;
            let r5: u64 = 0;
            bpf_csum_diff(
                r1,
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
                u64::from(low32(r4)),
                u64::from(low32(r5)),
            );
        }
        0
    }

    #[inline(never)]
    fn cls_helper_fail_range_3(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r6 = packet.start;
        let r7 = packet.end;
        r6 = r6.wrapping_add(1);
        let r1 = r6.wrapping_add(7);
        if r1 <= r7 {
            let r1 = r6;
            let r2: u64 = !0;
            let r3: u64 = 0;
            let r4: u64 = 0;
            let r5: u64 = 0;
            bpf_csum_diff(
                r1,
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
                u64::from(low32(r4)),
                u64::from(low32(r5)),
            );
        }
        0
    }

    #[inline(never)]
    fn test19_cls_helper_range_zero(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r6 = packet.start;
        let r7 = packet.end;
        r6 = r6.wrapping_add(1);
        let r1 = r6.wrapping_add(7);
        if r1 <= r7 {
            let r1 = r6;
            let r2: u64 = 0;
            let r3: u64 = 0;
            let r4: u64 = 0;
            let r5: u64 = 0;
            bpf_csum_diff(
                r1,
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
                u64::from(low32(r4)),
                u64::from(low32(r5)),
            );
        }
        0
    }

    #[inline(never)]
    fn test20_pkt_end_as_input(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r6 = packet.start;
        let r7 = packet.end;
        r6 = r6.wrapping_add(1);
        let r1 = r6.wrapping_add(7);
        if r1 <= r7 {
            let r1 = r7;
            let r2: u64 = 4;
            let r3: u64 = 0;
            let r4: u64 = 0;
            let r5: u64 = 0;
            bpf_csum_diff(
                r1,
                u64::from(low32(r2)),
                ptr::with_exposed_provenance(offset(r3)),
                u64::from(low32(r4)),
                u64::from(low32(r5)),
            );
        }
        0
    }

    #[inline(never)]
    fn to_packet_test21_wrong_reg(packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r6 = packet.start;
        let r7 = packet.end;
        r6 = r6.wrapping_add(1);
        let r1 = r6.wrapping_add(7);
        if r1 > r7 {
            const PROGRAM: [u64; 1] =
                [core::polyasm::ebpf::instruction(0x95, 0, 0, 0, 0)];
            return core::polyasm::ebpf::execute(&PROGRAM);
        }
        let r2: u64 = 4;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        );
        0
    }

    holds!(
        packet_test13_cls_helper_ok,
        test14_cls_helper_ok_sub,
        test19_cls_helper_range_zero     => [LinuxSafe, XDP]
    );
    breaks!(
        test15_cls_helper_fail_sub,
        cls_helper_fail_range_1,
        cls_helper_fail_range_2,
        cls_helper_fail_range_3,
        test20_pkt_end_as_input,
        to_packet_test21_wrong_reg     => [LinuxSafe, XDP]
    );
};

/// `progs/test_xdp_pull_data.c:13` and `:21`, `xdp_find_sizes` and
/// `xdp_pull_data_prog`: the first `xdp.frags` program stores
/// `sizeof(struct xdp_frame)` (40) into the global `xdpf_sz` and `__PAGE_SIZE
/// - XDP_PACKET_HEADROOM - (data_end - data)` (4096 - 256 less the linear
/// length) into `sinfo_sz`, returning `XDP_PASS` (2); the second returns
/// `XDP_DROP` (1) where the global `data_len` differs from `data_end -
/// data` or `bpf_xdp_pull_data(ctx, pull_len)` answers nonzero, then reads
/// the packet again, returns `XDP_DROP` where `data + 1024 + 1` passes
/// `data_end` or the byte at `data + 1024` differs from `0xbb`, and returns
/// `XDP_PASS`. `prog_tests/xdp_pull_data.c` states `ASSERT_OK_PTR(skel,
/// "test_xdp_pull_data__open_and_load")`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn xdp_find_sizes(
        packet: &[u8],
        xdpf_sz: &mut i32,
        sinfo_sz: &mut i32,
    ) -> u64 {
        let packet = packet.as_ptr_range();
        *xdpf_sz = 40;
        let linear =
            low32(address(packet.end).wrapping_sub(address(packet.start)));
        *sinfo_sz = (4096_u32 - 256).wrapping_sub(linear).cast_signed();
        2
    }

    holds!(xdp_find_sizes      => [LinuxSafe, XDP]);
};

/// `progs/test_xdp_link.c:7` and `:13`, `xdp_handler` and `tc_handler`,
/// and `progs/xdp_dummy.c:7` and `:13`, `xdp_dummy_prog` and
/// `__x64_sys_nop`: each returns at once, the first two 0 and the last two
/// `XDP_PASS` (2). `prog_tests/xdp_link.c` states `ASSERT_OK_PTR(skel1,
/// "skel_load")` on `test_xdp_link__open_and_load()`, and
/// `prog_tests/fexit_bpf2bpf.c` loads `xdp_dummy__open_and_load()` as the
/// target of its `freplace` and `fentry` programs: the kernel loads the four
/// programs.
const _: () = {
    #[inline(never)]
    fn xdp_handler() -> u64 {
        0
    }

    #[inline(never)]
    fn tc_handler() -> u64 {
        0
    }

    #[inline(never)]
    fn xdp_dummy_prog() -> u64 {
        2
    }

    #[inline(never)]
    fn __x64_sys_nop() -> u64 {
        2
    }

    holds!(xdp_handler, tc_handler, xdp_dummy_prog, __x64_sys_nop      => [
        LinuxSafe, XDP,
    ]);
};

/// Scalar and memory operations from `progs/test_xdp_with_devmap_helpers.c:15`,
/// `progs/test_xdp_with_devmap_frags_helpers.c:15`,
/// `prog_tests/xdp_devmap_attach.c`.
const _: () = {
    #[inline(never)]
    fn xdp_dummy_prog() -> u64 {
        2
    }

    #[inline(never)]
    fn xdp_dummy_dm_frags() -> u64 {
        2
    }

    holds!(
        xdp_dummy_prog,
        xdp_dummy_dm_frags     => [LinuxSafe, XDP]
    );
};

const _: () = {
    #[inline(never)]
    fn xdp_dummy_dm() -> u64 {
        2
    }

    #[inline(never)]
    fn xdp_dummy_dm_frags() -> u64 {
        2
    }

    holds!(xdp_dummy_dm, xdp_dummy_dm_frags      => [LinuxSafe, XDP]);
};

/// `progs/test_xdp_with_cpumap_helpers.c:16` to `:39`, `xdp_redir_prog`,
/// `xdp_dummy_prog`, `xdp_dummy_cm` and `xdp_dummy_cm_frags`, and
/// `progs/test_xdp_with_cpumap_frags_helpers.c:15` and `:21`,
/// `xdp_dummy_cm` and `xdp_dummy_cm_frags`: `xdp_redir_prog` returns
/// `bpf_redirect_map(&cpu_map, 0, 0)` on the CPU map `cpu_map`;
/// `xdp_dummy_cm` of the first object adds 1 to the global `redirect_count`
/// where `bpf_get_smp_processor_id()` answers 0 and returns `XDP_DROP` (1)
/// where `ingress_ifindex` (12) equals `IFINDEX_LO` (1); the others return
/// `XDP_PASS` (2). `prog_tests/xdp_cpumap_attach.c` states
/// `ASSERT_OK_PTR(skel, "test_xdp_with_cpumap_helpers__open_and_load")` on
/// both objects: the kernel loads the six programs.
const _: () = {
    #[inline(never)]
    fn xdp_dummy_prog() -> u64 {
        2
    }

    #[inline(never)]
    fn xdp_dummy_cm(
        context: &[u32; 6],
        redirect_count: &mut u32,
        scalars: &mut &[u64],
    ) -> u64 {
        if low32(next_scalar(scalars)) == 0 {
            *redirect_count = redirect_count.wrapping_add(1);
        }
        if load32(ptr::from_ref(context).cast::<u8>(), 12) == 1 {
            return 1;
        }
        2
    }

    #[inline(never)]
    fn xdp_dummy_cm_frags() -> u64 {
        2
    }

    holds!( xdp_dummy_prog, xdp_dummy_cm, xdp_dummy_cm_frags      => [
        LinuxSafe, XDP,
    ]);
};

const _: () = {
    #[inline(never)]
    fn xdp_dummy_cm() -> u64 {
        2
    }

    #[inline(never)]
    fn xdp_dummy_cm_frags() -> u64 {
        2
    }

    holds!(xdp_dummy_cm, xdp_dummy_cm_frags      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/test_xdp_devmap_tailcall.c:7`,
/// `prog_tests/xdp_devmap_attach.c`.
const _: () = {
    #[inline(never)]
    fn memory_word_at_20(context: &[u32; 6]) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 20)
    }

    holds!(memory_word_at_20     => [LinuxSafe, XDP]);
};

/// `progs/tc_dummy.c:9`, `entry`, and `progs/xdp_tx.c:6`, `xdp_tx`: the
/// `tc` program returns 1 and the `xdp` program `XDP_TX` (3).
/// `prog_tests/tailcalls.c` (`test_tailcall_hierarchy_count` on
/// `tc_dummy.bpf.o`) states `ASSERT_OK(err, "load obj")` on
/// `bpf_object__load`, and `prog_tests/test_xdp_veth.c` and
/// `prog_tests/xdp_bonding.c` state `ASSERT_OK_PTR` on
/// `xdp_tx__open_and_load()`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn entry() -> u64 {
        1
    }

    #[inline(never)]
    fn xdp_tx() -> u64 {
        3
    }

    holds!(entry, xdp_tx      => [LinuxSafe, XDP]);
};

/// `progs/test_tc_qevent.c:13` and `:20`, `qevent_redirect_verdict` and
/// `qevent_redirect_helper`, over the `.data` global `int redirect_ifindex`
/// (1) and the `.bss` counters `verdict_calls` and `helper_calls`: each
/// `tc` program adds 1 to its counter with the plain atomic and returns
/// `TCX_REDIRECT` (7) or `bpf_redirect(redirect_ifindex, 0)`.
/// `prog_tests/tc_qevent.c` states `ASSERT_OK_PTR(skel,
/// "test_tc_qevent__open_and_load")`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn qevent_redirect_verdict(verdict_calls: &AtomicU64) -> u64 {
        verdict_calls.fetch_add(1, Relaxed);
        7
    }

    holds!(qevent_redirect_verdict     => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/test_lwt_reroute.c:13`,
/// `prog_tests/lwt_reroute.c`.
const _: () = {
    #[inline(never)]
    fn test_lwt_reroute(context: &mut [u64; 24], packet: &[u8]) -> u64 {
        let skb = ptr::from_mut(context).cast::<u8>();
        let range = packet.as_ptr_range();
        if load32(skb, 8) != 0 {
            return 0;
        }
        if range.start.wrapping_add(20) > range.end {
            return 2;
        }
        let iph = range.start;
        store32(
            skb,
            8,
            u64::from(low32(load32(iph, 16)).swap_bytes() & 0xff),
        );
        if load32(skb, 8) == 0 {
            return 0;
        }
        128
    }

    holds!(test_lwt_reroute      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/test_xdp_bpf2bpf.c:46`,
/// `prog_tests/xdp_bpf2bpf.c`.
const _: () = {
    #[inline(never)]
    fn trace_on_exit(context: &[u64; 2], test_result_fexit: &mut u64) -> u64 {
        let ret =
            low32(load64(ptr::from_ref(context).cast::<u8>(), 8)).cast_signed();
        *test_result_fexit = i64::from(ret).cast_unsigned();
        0
    }

    holds!(trace_on_exit      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/test_tc_peer.c:17`,
/// `prog_tests/tc_redirect.c`.
const _: () = {
    #[inline(never)]
    fn tc_chk() -> u64 {
        2
    }

    holds!(
        tc_chk     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/test_tc_link.c:27`,
/// `prog_tests/tc_links.c`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro seen($($name:ident => $r0:literal;)+) {
        $(
            #[inline(never)]
            fn $name(
                flag: &mut bool,) -> u64 {
                *flag = true;
                i64::from($r0).cast_unsigned()
            }
        )+
    }

    seen! {
        tc2 => -1;
        tc3 => -1;
        tc4 => -1;
        tc5 => 0;
        tc6 => 0;
    }

    holds!(tc2, tc3, tc4, tc5, tc6      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/test_xdp_do_redirect.c:31`,
/// `prog_tests/xdp_do_redirect.c`.
const _: () = {
    #[inline(always)]
    fn check_pkt(packet: &mut [u8], mark: u32) -> bool {
        let range = packet.as_mut_ptr_range();
        let data = range.start;
        let iph = data.wrapping_add(14);
        let payload = data.wrapping_add(14 + 40 + 8);
        if payload.wrapping_add(1) > range.end {
            return false;
        }
        if load8(iph, 6) != 17 || load8(payload, 0) != 0x42 {
            return false;
        }
        store8(payload, 0, u64::from(mark));
        true
    }

    #[inline(never)]
    fn xdp_count_pkts(packet: &mut [u8], pkts_seen_xdp: &mut i32) -> u64 {
        if check_pkt(packet, 0) {
            *pkts_seen_xdp = pkts_seen_xdp.wrapping_add(1);
        }
        1
    }

    #[inline(never)]
    fn tc_count_pkts(packet: &mut [u8], pkts_seen_tc: &mut i32) -> u64 {
        if check_pkt(packet, 0x45) {
            *pkts_seen_tc = pkts_seen_tc.wrapping_add(1);
        }
        0
    }
    holds!( xdp_count_pkts, tc_count_pkts      => [LinuxSafe, XDP]);
};

/// `progs/test_tc_neigh.c:57` to `:103`, `tc_chk`, `tc_dst` and `tc_src`,
/// over the `.rodata` ifindexes `IFINDEX_SRC` and `IFINDEX_DST`: `tc_chk`
/// returns `TC_ACT_SHOT` (2) where the Ethernet header passes `data_end` or
/// its first three words hold zero, and `TC_ACT_OK` (0) otherwise; `tc_dst`
/// and `tc_src` take `redirect` from `is_remote_ep_v4` (the IPv4 `daddr`
/// against `__bpf_constant_htonl(ip4_src)` (`0xac100164`) or `ip4_dst`
/// (`0xac100264`)) for `ETH_P_IP` and `is_remote_ep_v6` (the IPv6 `daddr`
/// against `ip6_src` or `ip6_dst`, the 16 bytes of `{..., 0x01 or 0x02,
/// 0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe}`) for `ETH_P_IPV6`, each false where
/// a header passes `data_end`; they return `TC_ACT_OK` without `redirect`,
/// zero the 12 MAC bytes through `bpf_skb_store_bytes` (`TC_ACT_SHOT` for a
/// negative answer), and return `bpf_redirect_neigh(IFINDEX_SRC, NULL, 0,
/// 0)` or `IFINDEX_DST`. `prog_tests/tc_redirect.c` states
/// `ASSERT_OK(err, "test_tc_neigh__load")`: the kernel loads the three
/// programs.
const _: () = {
    #[inline(never)]
    fn tc_chk(packet: &[u8]) -> u64 {
        let range = packet.as_ptr_range();
        let raw = range.start;
        if range.start.wrapping_add(14) > range.end {
            return 2;
        }
        if load32(raw, 0) == 0 && load32(raw, 4) == 0 && load32(raw, 8) == 0 {
            2
        } else {
            0
        }
    }

    holds!(
        tc_chk     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/test_tc_neigh_fib.c:69`,
/// `progs/test_tc_neigh.c`, `prog_tests/tc_redirect.c`.
const _: () = {
    #[inline(never)]
    fn tc_chk(packet: &[u8]) -> u64 {
        let range = packet.as_ptr_range();
        let raw = range.start;
        if range.start.wrapping_add(14) > range.end {
            return 2;
        }
        if load32(raw, 0) == 0 && load32(raw, 4) == 0 && load32(raw, 8) == 0 {
            2
        } else {
            0
        }
    }

    holds!(
        tc_chk     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/test_pkt_access.c:30`,
/// `prog_tests/dynptr.c`, `prog_tests/kfree_skb.c`,
/// `prog_tests/prog_run_opts.c`.
const _: () = {
    const MAX_STACK: usize = 512 - 2 * 32;

    #[inline(never)]
    fn test_pkt_access_subprog1(skb: &[u64; 24]) -> i32 {
        low32(load32(ptr::from_ref(skb).cast::<u8>(), 0))
            .wrapping_mul(2)
            .cast_signed()
    }

    #[inline(never)]
    fn test_pkt_access_subprog2(val: i32, skb: &[u64; 24]) -> i32 {
        low32(load32(ptr::from_ref(skb).cast::<u8>(), 0))
            .wrapping_mul(val.cast_unsigned())
            .cast_signed()
    }

    #[inline(never)]
    fn buffer_length(skb: *const [u64; 24]) -> i32 {
        global();
        let buf = [0_u8; MAX_STACK];
        let _sink = buf[MAX_STACK - 1];
        low32(load32(skb.cast::<u8>(), 0)).cast_signed()
    }

    #[inline(never)]
    fn get_constant(val: i64) -> i32 {
        global();
        low32(val.wrapping_sub(122).cast_unsigned()).cast_signed()
    }

    #[inline(never)]
    fn buffer_word(val: i32, skb: *const [u64; 24], var: i32) -> i32 {
        global();
        let buf = [0_u8; MAX_STACK];
        let _sink = buf[MAX_STACK - 1];
        low32(load32(skb.cast::<u8>(), 40))
            .cast_signed()
            .wrapping_mul(val)
            .wrapping_mul(var)
    }

    #[inline(never)]
    fn test_pkt_access_subprog3(val: i32, skb: *const [u64; 24]) -> i32 {
        global();
        buffer_length(skb).wrapping_mul(buffer_word(
            val,
            skb,
            get_constant(123),
        ))
    }

    #[inline(never)]
    fn test_pkt_write_access_subprog(
        data: *mut u8,
        data_end: *mut u8,
        off: u32,
    ) -> i32 {
        global();
        if off > 14 + 40 {
            return -1;
        }
        let tcp = data.wrapping_add(offset(u64::from(off)));
        if tcp.wrapping_add(20) > data_end {
            return -1;
        }
        store16(tcp, 16, u64::from(low16(load16(tcp, 16)).wrapping_add(1)));
        0
    }

    #[inline(never)]
    fn test_pkt_access(skb: &[u64; 24], packet: &mut [u8]) -> u64 {
        let range = packet.as_mut_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let eth = data;
        let mut tcp: *mut u8 = ptr::null_mut();
        let mut proto: u64 = 255;
        if eth.wrapping_add(14) > data_end {
            return 2;
        }
        if load16(eth, 12) == u64::from(0x0800_u16.to_be()) {
            let iph = eth.wrapping_add(14);
            if iph.wrapping_add(20) > data_end {
                return 2;
            }
            let ihl_len = offset((load8(iph, 0) & 0xf) * 4);
            proto = load8(iph, 9);
            tcp = iph.wrapping_add(ihl_len);
        } else if load16(eth, 12) == u64::from(0x86DD_u16.to_be()) {
            let ip6h = eth.wrapping_add(14);
            if ip6h.wrapping_add(40) > data_end {
                return 2;
            }
            proto = load8(ip6h, 6);
            tcp = ip6h.wrapping_add(40);
        }
        let len = low32(load32(ptr::from_ref(skb).cast::<u8>(), 0));
        if test_pkt_access_subprog1(skb).cast_unsigned() != len.wrapping_mul(2)
        {
            return 2;
        }
        if test_pkt_access_subprog2(2, skb).cast_unsigned()
            != len.wrapping_mul(2)
        {
            return 2;
        }
        let ifindex = low32(load32(ptr::from_ref(skb).cast::<u8>(), 40));
        if test_pkt_access_subprog3(3, ptr::from_ref(skb)).cast_unsigned()
            != len.wrapping_mul(3).wrapping_mul(ifindex)
        {
            return 2;
        }
        if !tcp.is_null() {
            let off = low32(address(tcp).wrapping_sub(address(data)));
            if test_pkt_write_access_subprog(data, data_end, off) != 0 {
                return 2;
            }
            if tcp.wrapping_add(20) > data_end || proto != 6 {
                return 2;
            }
            if tcp.wrapping_add(18) > data_end {
                return 2;
            }
            if load16(tcp, 18) == 123 {
                return 0;
            }
        }
        i64::from(-1_i32).cast_unsigned()
    }

    holds!(test_pkt_access      => [LinuxSafe, XDP]);
};

/// `progs/test_xdp_vlan.c:106` to `:258`, `xdp_drop_vlan_4011`,
/// `xdp_vlan_change`, `xdp_vlan_remove_outer`, `xdp_vlan_remove_outer2` and
/// `tc_vlan_push`: `parse_eth_frame` answers false where the Ethernet header
/// and two 4-byte `struct _vlan_hdr` pass `data_end`, and otherwise fills
/// the zeroed 10-byte `struct parse_pkt` (`l3_proto` 0, `l3_offset` 2,
/// `vlan_outer` 4, `vlan_inner` 6, `vlan_outer_offset` 8,
/// `vlan_inner_offset` 9) from an outer and an inner tag of `ETH_P_8021Q`
/// (0x8100) or `ETH_P_8021AD` (0x88A8), each VLAN id `bpf_ntohs(TCI) &
/// VLAN_VID_MASK` (0x0fff). Each `xdp` program returns `XDP_ABORTED` (0)
/// where the parse fails; `xdp_drop_vlan_4011` returns `XDP_ABORTED` for the
/// outer id `TESTVLAN` (4011) and `XDP_PASS` (2) otherwise;
/// `xdp_vlan_change` rewrites the outer TCI to `bpf_htons((bpf_ntohs(TCI) &
/// 0xf000U) | TO_VLAN)` (`TO_VLAN` 0) at `data + vlan_outer_offset` for that
/// id; `xdp_vlan_remove_outer` and `xdp_vlan_remove_outer2` return
/// `XDP_PASS` without an outer tag, move the two MAC addresses 4 bytes up
/// (`__builtin_memmove(dest, data, ETH_ALEN * 2)`, and the three 32-bit
/// words `p[3] = p[2]; p[2] = p[1]; p[1] = p[0];`), call
/// `bpf_xdp_adjust_head(ctx, VLAN_HDR_SZ)` (4) and return `XDP_PASS`; the
/// `tc` program `tc_vlan_push` calls `bpf_skb_vlan_push(ctx,
/// bpf_htons(ETH_P_8021Q), TESTVLAN)` and returns `TC_ACT_OK` (0).
/// `prog_tests/xdp_vlan.c` states `ASSERT_OK_PTR(skel,
/// "xdp_vlan__open_and_load")`: the kernel loads the five programs.
const _: () = {
    const TO_VLAN: u32 = 0;

    #[inline(always)]
    fn parse_eth_frame(
        eth: *const u8,
        data_end: *const u8,
        pkt: *mut u8,
    ) -> bool {
        let mut offset: u8 = 14;
        if eth.wrapping_add(usize::from(offset)).wrapping_add(2 * 4) > data_end
        {
            return false;
        }
        let mut eth_type = load16(eth, 12);
        if eth_type == u64::from(0x8100_u16.to_be())
            || eth_type == u64::from(0x88A8_u16.to_be())
        {
            let vlan_hdr = eth.wrapping_add(usize::from(offset));
            store8(pkt, 8, u64::from(offset));
            store16(
                pkt,
                4,
                u64::from(low16(load16(vlan_hdr, 0)).swap_bytes() & 0x0fff),
            );
            eth_type = load16(vlan_hdr, 2);
            offset = offset.wrapping_add(4);
        }
        if eth_type == u64::from(0x8100_u16.to_be())
            || eth_type == u64::from(0x88A8_u16.to_be())
        {
            let vlan_hdr = eth.wrapping_add(usize::from(offset));
            store8(pkt, 9, u64::from(offset));
            store16(
                pkt,
                6,
                u64::from(low16(load16(vlan_hdr, 0)).swap_bytes() & 0x0fff),
            );
            eth_type = load16(vlan_hdr, 2);
            offset = offset.wrapping_add(4);
        }
        store16(pkt, 0, u64::from(low16(eth_type).swap_bytes()));
        store16(pkt, 2, u64::from(offset));
        true
    }

    #[inline(never)]
    fn xdp_drop_vlan_4011(packet: &[u8]) -> u64 {
        let range = packet.as_ptr_range();
        let mut pkt = [0_u8; 10];
        if !parse_eth_frame(range.start, range.end, pkt.as_mut_ptr()) {
            return 0;
        }
        if load16(pkt.as_ptr(), 4) == 4011 {
            return 0;
        }
        2
    }

    #[inline(never)]
    fn xdp_vlan_change(packet: &mut [u8]) -> u64 {
        let range = packet.as_mut_ptr_range();
        let data = range.start;
        let mut pkt = [0_u8; 10];
        if !parse_eth_frame(data, range.end, pkt.as_mut_ptr()) {
            return 0;
        }
        if load16(pkt.as_ptr(), 4) == 4011 {
            let vlan_hdr = data.wrapping_add(offset(load8(pkt.as_ptr(), 8)));
            let tci = u32::from(low16(load16(vlan_hdr, 0)).swap_bytes());
            store16(
                vlan_hdr,
                0,
                u64::from(
                    low16(u64::from((tci & 0xf000) | TO_VLAN)).swap_bytes(),
                ),
            );
        }
        2
    }

    holds!(
        xdp_drop_vlan_4011,
        xdp_vlan_change     => [LinuxSafe, XDP]
    );
};

/// `progs/xdp_features.c:156` to `:252`, `xdp_tester_check_tx`,
/// `xdp_tester_check_rx`, `xdp_do_pass`, `xdp_do_drop`, `xdp_do_aborted`,
/// `xdp_do_tx`, `xdp_do_redirect`, `xdp_exception`,
/// `tp_xdp_cpumap_kthread` and `xdp_do_redirect_cpumap`, over the arrays
/// `stats` and `dut_stats` (one `__u32`), the cpumap `cpu_map`, the devmap
/// `dev_map` and the frozen `.rodata` addresses `tester_addr` and
/// `dut_addr` (`struct in6_addr`, which the tool `xdp_features.c` writes
/// from its arguments before the load): `xdp_process_echo_packet` answers
/// `-EINVAL` (-22) unless the frame holds, within `data_end`, an Ethernet
/// header, an IPv4 header whose addresses equal the last words of the two
/// addresses (`s6_addr32[3]`, swapped by `dut`) or an IPv6 header whose
/// addresses equal them (`ipv6_addr_equal`), protocol `IPPROTO_UDP`, an
/// 8-byte UDP header whose `dest` (for `dut`) or `source` is
/// `bpf_htons(DUT_ECHO_PORT)` (12346) and a 4-byte `struct tlv_hdr` whose
/// `bpf_htons(type)` is `CMD_ECHO` (2), and 0 then; `xdp_update_stats`
/// answers `-EINVAL` where the packet fails and otherwise adds 1 to the
/// `__u32` of `dut_stats` or `stats` at key 0 with the plain atomic. The
/// `xdp` programs return `XDP_PASS` (2) where the packet fails, and
/// otherwise `XDP_PASS`, `XDP_DROP` (1), `XDP_ABORTED` (0), `XDP_TX` (3)
/// after swapping `h_source` and `h_dest` through the 6-byte `tmp_mac`, or
/// `bpf_redirect_map(&cpu_map, 0, 0)`; the `tp_btf` programs add 1 to
/// `dut_stats` and return 0; the `xdp/cpumap` program swaps the MAC
/// addresses and returns `bpf_redirect_map(&dev_map, 0, 0)`. The tool
/// `xdp_features.c`, which `test_xdp_features.sh` runs, ends with "Failed
/// to load and verify BPF skeleton" where `xdp_features__load(skel)` fails:
/// the kernel loads the ten programs.
const _: () = {
    #[inline(always)]
    fn ipv6_addr_equal(a: *const u8, b: *const u8) -> bool {
        load32(a, 0) == load32(b, 0)
            && load32(a, 4) == load32(b, 4)
            && load32(a, 8) == load32(b, 8)
            && load32(a, 12) == load32(b, 12)
    }

    #[inline(always)]
    fn xdp_process_echo_packet(
        data: *const u8,
        data_end: *const u8,
        dut: bool,
        tester_addr: &[u8; 16],
        dut_addr: &[u8; 16],
    ) -> i32 {
        let eh = data;
        let uh;
        if eh.wrapping_add(14) > data_end {
            return -22;
        }
        if load16(eh, 12) == u64::from(0x0800_u16.to_be()) {
            let saddr = if dut {
                load32(tester_addr.as_ptr(), 12)
            } else {
                load32(dut_addr.as_ptr(), 12)
            };
            let daddr = if dut {
                load32(dut_addr.as_ptr(), 12)
            } else {
                load32(tester_addr.as_ptr(), 12)
            };
            let ih = eh.wrapping_add(14);
            if ih.wrapping_add(20) > data_end {
                return -22;
            }
            if saddr != load32(ih, 12) {
                return -22;
            }
            if daddr != load32(ih, 16) {
                return -22;
            }
            if load8(ih, 9) != 17 {
                return -22;
            }
            uh = ih.wrapping_add(20);
        } else if load16(eh, 12) == u64::from(0x86DD_u16.to_be()) {
            let saddr: [u8; 16] = if dut { *tester_addr } else { *dut_addr };
            let daddr: [u8; 16] = if dut { *dut_addr } else { *tester_addr };
            let ih6 = eh.wrapping_add(14);
            if ih6.wrapping_add(40) > data_end {
                return -22;
            }
            if !ipv6_addr_equal(saddr.as_ptr(), ih6.wrapping_add(8)) {
                return -22;
            }
            if !ipv6_addr_equal(daddr.as_ptr(), ih6.wrapping_add(24)) {
                return -22;
            }
            if load8(ih6, 6) != 17 {
                return -22;
            }
            uh = ih6.wrapping_add(40);
        } else {
            return -22;
        }
        if uh.wrapping_add(8) > data_end {
            return -22;
        }
        let port = if dut { load16(uh, 2) } else { load16(uh, 0) };
        if port != u64::from(12346_u16.to_be()) {
            return -22;
        }
        let tlv = uh.wrapping_add(8);
        if tlv.wrapping_add(4) > data_end {
            return -22;
        }
        if low16(load16(tlv, 0)).swap_bytes() == 2 {
            0
        } else {
            -22
        }
    }

    #[inline(never)]
    fn xdp_do_aborted(
        packet: &[u8],
        tester_addr: &[u8; 16],
        dut_addr: &[u8; 16],
    ) -> u64 {
        let range = packet.as_ptr_range();
        if xdp_process_echo_packet(
            range.start,
            range.end,
            true,
            tester_addr,
            dut_addr,
        ) != 0
        {
            return 2;
        }
        0
    }
    holds!(
        xdp_do_aborted     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/test_tc_dtime.c:214`,
/// `prog_tests/tc_redirect.c`.
const _: () = {
    #[repr(C)]
    struct Globals {
        dtimes: [[u32; 7]; 10],
        errs: [[u32; 7]; 10],
        test: u32,
    }

    #[inline(never)]
    fn inc_dtimes(g: &mut Globals, idx: u32) {
        if g.test < 10 {
            let slot = &mut g.dtimes[offset(u64::from(g.test))]
                [offset(u64::from(idx))];
            *slot = slot.wrapping_add(1);
        } else {
            let slot = &mut g.dtimes[9][offset(u64::from(idx))];
            *slot = slot.wrapping_add(1);
        }
    }

    #[inline(never)]
    fn inc_errs(g: &mut Globals, idx: u32) {
        if g.test < 10 {
            let slot =
                &mut g.errs[offset(u64::from(g.test))][offset(u64::from(idx))];
            *slot = slot.wrapping_add(1);
        } else {
            let slot = &mut g.errs[9][offset(u64::from(idx))];
            *slot = slot.wrapping_add(1);
        }
    }

    #[inline(always)]
    fn buffer_protocol(r#type: i32) -> i32 {
        r#type & 0xff
    }

    #[inline(always)]
    fn fwdns_clear_dtime(g: &Globals) -> bool {
        g.test == 0
    }

    #[inline(always)]
    fn get_proto(g: &Globals) -> u8 {
        match g.test {
            3 | 4 | 7 | 8 => 17,
            _ => 6,
        }
    }

    #[inline(always)]
    fn v6_equal(a: *const u8, b: &[u8; 16]) -> bool {
        load32(a, 0) == load32(b.as_ptr(), 0)
            && load32(a, 4) == load32(b.as_ptr(), 4)
            && load32(a, 8) == load32(b.as_ptr(), 8)
            && load32(a, 12) == load32(b.as_ptr(), 12)
    }

    #[inline(never)]
    fn buffer_kind(skb: *const [u64; 24], packet: &[u8], g: &Globals) -> i32 {
        let skb = skb.cast::<u8>();
        const IP6_SRC: [u8; 16] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xde,
            0xad, 0xbe, 0xef, 0xca, 0xfe,
        ];
        const IP6_DST: [u8; 16] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xde,
            0xad, 0xbe, 0xef, 0xca, 0xfe,
        ];
        let dst_ns_port =
            low16(u64::from(50000_u32.wrapping_add(g.test))).swap_bytes();
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let mut ns: u8 = 0;
        let inet_proto: u8;
        let trans: *const u8;
        if load32(skb, 16) == u64::from(0x0800_u16.to_be()) {
            let iph = data.wrapping_add(14);
            if iph.wrapping_add(20) > data_end {
                return -1;
            }
            if load32(iph, 12) == u64::from(0xac100164_u32.to_be()) {
                ns = 1;
            } else if load32(iph, 12) == u64::from(0xac100264_u32.to_be()) {
                ns = 2;
            }
            inet_proto = low8(load8(iph, 9));
            trans = iph.wrapping_add(20);
        } else if load32(skb, 16) == u64::from(0x86DD_u16.to_be()) {
            let ip6h = data.wrapping_add(14);
            if ip6h.wrapping_add(40) > data_end {
                return -1;
            }
            if v6_equal(ip6h.wrapping_add(8), &IP6_SRC) {
                ns = 1;
            } else if v6_equal(ip6h.wrapping_add(8), &IP6_DST) {
                ns = 2;
            }
            inet_proto = low8(load8(ip6h, 6));
            trans = ip6h.wrapping_add(40);
        } else {
            return 0;
        }
        if ns == 0 || inet_proto != get_proto(g) {
            return 0;
        }
        let (sport, dport) = match inet_proto {
            6 => {
                let th = trans;
                if th.wrapping_add(20) > data_end {
                    return -1;
                }
                (low16(load16(th, 0)), low16(load16(th, 2)))
            }
            17 => {
                let uh = trans;
                if uh.wrapping_add(8) > data_end {
                    return -1;
                }
                (low16(load16(uh, 0)), low16(load16(uh, 2)))
            }
            _ => return 0,
        };
        if (ns == 1 && dport == dst_ns_port)
            || (ns == 2 && sport == dst_ns_port)
        {
            return (i32::from(ns) << 8) | i32::from(inet_proto);
        }
        0
    }

    #[inline(never)]
    fn egress_host(
        context: &mut [u64; 24],
        packet: &[u8],
        g: &mut Globals,
    ) -> u64 {
        let skb = ptr::from_mut(context).cast::<u8>();
        let skb_type = buffer_kind(skb.cast(), packet, g);
        if skb_type == -1 {
            return 2;
        }
        if skb_type == 0 {
            return 0;
        }
        if buffer_protocol(skb_type) == 6 {
            if load8(skb, 180) == 1 && load64(skb, 152) != 0 {
                inc_dtimes(g, 5);
            } else {
                inc_errs(g, 5);
            }
        } else if buffer_protocol(skb_type) == 17 {
            if load8(skb, 180) == 2 && load64(skb, 152) != 0 {
                inc_dtimes(g, 5);
            } else {
                inc_errs(g, 5);
            }
        } else if load8(skb, 180) == 0 && load64(skb, 152) != 0 {
            inc_errs(g, 5);
        }
        store64(skb, 152, 0x0b9fbeef);
        0
    }

    #[inline(never)]
    fn ingress_host(
        context: &[u64; 24],
        packet: &[u8],
        g: &mut Globals,
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let skb_type = buffer_kind(skb.cast(), packet, g);
        if skb_type == -1 {
            return 2;
        }
        if skb_type == 0 {
            return 0;
        }
        if load8(skb, 180) == 1 && load64(skb, 152) == 0x2b9fbeef {
            inc_dtimes(g, 4);
        } else {
            inc_errs(g, 4);
        }
        0
    }

    #[inline(never)]
    fn ingress_fwdns_prio100(
        context: &mut [u64; 24],
        packet: &[u8],
        g: &mut Globals,
    ) -> u64 {
        let skb = ptr::from_mut(context).cast::<u8>();
        let skb_type = buffer_kind(skb.cast(), packet, g);
        if skb_type == -1 {
            return 2;
        }
        if skb_type == 0 {
            return 0;
        }
        if load64(skb, 152) == 0x0b9fbeef {
            inc_errs(g, 0);
        }
        if fwdns_clear_dtime(g) {
            store64(skb, 152, 0);
        }
        (-1_i64).cast_unsigned()
    }

    #[inline(never)]
    fn egress_fwdns_prio100(
        context: &mut [u64; 24],
        packet: &[u8],
        g: &mut Globals,
    ) -> u64 {
        let skb = ptr::from_mut(context).cast::<u8>();
        let skb_type = buffer_kind(skb.cast(), packet, g);
        if skb_type == -1 {
            return 2;
        }
        if skb_type == 0 {
            return 0;
        }
        if load64(skb, 152) == 0x1b9fbeef {
            inc_dtimes(g, 2);
        } else {
            inc_errs(g, 2);
        }
        if fwdns_clear_dtime(g) {
            store64(skb, 152, 0);
        }
        (-1_i64).cast_unsigned()
    }

    holds!(
        egress_host,
        ingress_host,
        ingress_fwdns_prio100,
        egress_fwdns_prio100     => [LinuxSafe, XDP]
    );
};

/// `progs/test_parse_tcp_hdr_opt.c:82`, `xdp_ingress_v6`, over the `.rodata`
/// constants `tcp_hdr_opt_kind_tpr` (0xFD), `tcp_hdr_opt_len_tpr` (6) and
/// `tcp_hdr_opt_max_opt_checks` (15) and the `.bss` global `server_id`: the
/// `xdp` program returns `XDP_DROP` (1) where the 20-byte TCP header at
/// `sizeof(struct ethhdr) + sizeof(struct ipv6hdr)` (54) passes `data_end`
/// or the option length `(doff * 4) - sizeof(struct tcphdr)`, kept in a
/// `__u8`, falls below 6; it walks the options with the `static`
/// `parse_hdr_opt` at most 15 times over `struct hdr_opt_state`
/// (`server_id`, `byte_offset` from 74, `hdr_bytes_remaining`): -1 where the
/// option byte at `data + byte_offset` or its length byte passes `data_end`,
/// for `TCPOPT_EOL` (0), fewer than 2 remaining bytes, a length past the
/// remaining bytes or a `tpr` option of another length or passing
/// `data_end`, 0 after stepping past `TCPOPT_NOP` (1) or another option, and
/// 1 after loading the 4-byte server id at `tcp_opt[2]`; the loop stops at a
/// nonzero answer or no remaining byte, and the program returns `XDP_DROP`
/// for a zero server id and `XDP_PASS` (2) after storing it.
/// `prog_tests/parse_tcp_hdr_opt.c` states `ASSERT_OK_PTR(skel,
/// "skel_open_and_load")` on `test_parse_tcp_hdr_opt__open_and_load()`: the
/// kernel loads the program.
const _: () = {
    const TCP_HDR_OPT_KIND_TPR: u32 = 0xFD;
    const TCP_HDR_OPT_LEN_TPR: u32 = 6;
    const TCP_HDR_OPT_MAX_OPT_CHECKS: u32 = 15;

    #[repr(C)]
    struct HdrOptState {
        server_id: u32,
        byte_offset: u8,
        hdr_bytes_remaining: u8,
    }

    fn parse_hdr_opt(packet: &[u8], state: &mut HdrOptState) -> i32 {
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let tcp_opt = data.wrapping_add(usize::from(state.byte_offset));
        if tcp_opt.wrapping_add(1) > data_end {
            return -1;
        }
        let kind = low8(load8(tcp_opt, 0));
        if kind == 0 {
            return -1;
        }
        if kind == 1 {
            state.hdr_bytes_remaining =
                state.hdr_bytes_remaining.wrapping_sub(1);
            state.byte_offset = state.byte_offset.wrapping_add(1);
            return 0;
        }
        if state.hdr_bytes_remaining < 2
            || tcp_opt.wrapping_add(1 + 1) > data_end
        {
            return -1;
        }
        let hdr_len = low8(load8(tcp_opt, 1));
        if hdr_len > state.hdr_bytes_remaining {
            return -1;
        }
        if u32::from(kind) == TCP_HDR_OPT_KIND_TPR {
            if u32::from(hdr_len) != TCP_HDR_OPT_LEN_TPR {
                return -1;
            }
            if tcp_opt.wrapping_add(offset(u64::from(TCP_HDR_OPT_LEN_TPR)))
                > data_end
            {
                return -1;
            }
            state.server_id = low32(load32(tcp_opt, 2));
            return 1;
        }
        state.hdr_bytes_remaining =
            state.hdr_bytes_remaining.wrapping_sub(hdr_len);
        state.byte_offset = state.byte_offset.wrapping_add(hdr_len);
        0
    }

    #[inline(never)]
    fn xdp_ingress_v6(packet: &[u8], server_id: &mut u32) -> u64 {
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let mut opt_state = HdrOptState {
            server_id: 0,
            byte_offset: 0,
            hdr_bytes_remaining: 0,
        };
        let tcp_offset: u64 = 14 + 40;
        let tcp_hdr = data.wrapping_add(offset(tcp_offset));
        if tcp_hdr.wrapping_add(20) > data_end {
            return 1;
        }
        let tcp_hdr_opt_len =
            low8(((load8(tcp_hdr, 12) >> 4) * 4).wrapping_sub(20));
        if u32::from(tcp_hdr_opt_len) < TCP_HDR_OPT_LEN_TPR {
            return 1;
        }
        opt_state.hdr_bytes_remaining = tcp_hdr_opt_len;
        opt_state.byte_offset = low8(20 + tcp_offset);
        for _i in 0..TCP_HDR_OPT_MAX_OPT_CHECKS {
            let err = parse_hdr_opt(packet, &mut opt_state);
            if err != 0 || opt_state.hdr_bytes_remaining == 0 {
                break;
            }
        }
        if opt_state.server_id == 0 {
            return 1;
        }
        *server_id = opt_state.server_id;
        2
    }

    holds!(xdp_ingress_v6      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from
/// `tools/testing/selftests/net/lib/xdp_dummy.bpf.c:7`,
/// `tools/testing/selftests/net`.
const _: () = {
    #[inline(never)]
    fn xdp_dummy_prog() -> u64 {
        2
    }

    #[inline(never)]
    fn xdp_dummy_prog_frags() -> u64 {
        2
    }

    holds!(xdp_dummy_prog, xdp_dummy_prog_frags      => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/tests/ldxb-0offset.data`, `ldxb-small-offset.data` and
/// `ldxb-large-offset.data`: byte loads through copies of `r1`, the memory of
/// `-- mem`, at the offsets 0, 1 and 2 of 3 bytes (`mov %r7, %r1; add %r7,
/// 1; ldxb %r7, [%r7+0]` and its siblings, summed, `-- result 0x06`), at
/// `0x08` and `0x7f` of 144 bytes, and at `0x80` and `0x88` of 144 bytes
/// (`-- result 0x05` twice), each inside the memory: uBPF loads the three
/// programs.
const _: () = {
    #[inline(never)]
    fn ldxb_0offset(mem: &[u8; 3]) -> u64 {
        let r1 = mem.as_ptr();
        let _r0: u64 = 0;
        let r2 = r1;
        let mut r7 = r1;
        let mut r8 = r1;
        r7 = r7.wrapping_add(1);
        r8 = r8.wrapping_add(2);
        let mut r0 = load8(r2, 0);
        let r7 = load8(r7, 0);
        let r8 = load8(r8, 0);
        r0 = r0.wrapping_add(r7);
        r0 = r0.wrapping_add(r8);
        r0
    }

    #[inline(never)]
    fn ldxb_small_offset(mem: &[u8; 144]) -> u64 {
        let r1 = mem.as_ptr();
        let r2 = load8(r1, 0x08);
        let r8 = load8(r1, 0x7f);
        let mut r0 = r2;
        r0 = r0.wrapping_add(r8);
        r0
    }

    #[inline(never)]
    fn ldxb_large_offset(mem: &[u8; 144]) -> u64 {
        let r1 = mem.as_ptr();
        let r2 = load8(r1, 0x80);
        let r8 = load8(r1, 0x88);
        let mut r0 = r2;
        r0 = r0.wrapping_add(r8);
        r0
    }

    holds!(ldxb_0offset, ldxb_small_offset, ldxb_large_offset      => [EBPF]);
};

/// `3rd/ubpf/tests/tcp-port-80/match.data`, `nomatch.data`,
/// `nomatch-ethertype.data` and `nomatch-proto.data`, each running
/// `tcp-port-80.asm` over 100 bytes of `-- mem`: the little-endian half of
/// bytes 12 and 13 against the ethertype 8, byte 23 against the protocol 6,
/// then `r1 += 14 + (byte 14 & 0xf) * 4`, the TCP header past an IP header
/// of at most 60 bytes, and its destination and source ports (`ldxh [%r1+2]`,
/// `ldxh [%r1]`) against `0x5000`, every load inside the 100 bytes (`--
/// result 0x1`, then `0x0` three times): uBPF loads the four programs. Each
/// row spells one file: its name and the length of its memory.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro tcp_port_80($($name:ident: $len:literal;)+) {
        $(
            #[inline(never)]
            fn $name(mem: &[u8; $len]) -> u64 {
                let mut r1 = mem.as_ptr();
                let r2 = load8(r1, 12);
                let mut r3 = load8(r1, 13);
                r3 <<= 0x8;
                r3 |= r2;
                let mut r0: u64 = 0x0;
                if r3 != 0x8 {
                    return r0;
                }
                let r2 = load8(r1, 23);
                if r2 != 0x6 {
                    return r0;
                }
                let mut r2 = load8(r1, 14);
                r1 = r1.wrapping_add(0xe);
                r2 &= 0xf;
                r2 <<= 0x2;
                r1 = r1.wrapping_add(offset(r2));
                let r2 = load16(r1, 2);
                if r2 != 0x5000 {
                    let r1 = load16(r1, 0);
                    if r1 != 0x5000 {
                        return r0;
                    }
                }
                r0 = 0x1;
                r0
            }

            holds!($name => [EBPF]);
        )+
    }

    tcp_port_80! {
        tcp_port_80_match: 100;
        tcp_port_80_nomatch: 100;
        tcp_port_80_nomatch_ethertype: 100;
        tcp_port_80_nomatch_proto: 100;
    }
};

/// `3rd/ubpf/tests/tcp-sack/match.data` and `nomatch.data`, each running
/// `tcp-sack.asm` (the program clang compiles from `tcp-sack.c`) over the 78
/// bytes of `pkt-sack.hex` and the 66 bytes of `pkt-nosack.hex`: past the
/// ethertype and protocol checks of `tcp-port-80`, the program reads the
/// data offset of the TCP header (`ldxh %r4, [%r1+12]; rsh %r4, 0x2; and
/// %r4, 0x3c`), and walks the options from `r1 + 20` while the offset `r3`
/// stays below the option length `r2 = r4 - 20` (`jsgt %r2, %r3, -18`):
/// kind 0 ends the walk with 0, kind 5 (SACK) returns 1, and the length
/// byte at `r4 + 1` moves the offset, kind 1 adding 1 more. The two packets
/// keep each load inside their bytes (`-- result 0x1` and `0x0`); a packet
/// of the same length whose header lengths reach past its end runs into the
/// bounds check of the interpreter. uBPF loads the two programs. Each row
/// spells one file: its name and the length of its memory.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro tcp_sack($($name:ident: $len:literal;)+) {
        $(
            #[inline(never)]
            fn $name(mem: &[u8; $len]) -> u64 {
                let mut r1 = mem.as_ptr();
                let r2 = load8(r1, 12);
                let mut r3 = load8(r1, 13);
                r3 <<= 0x8;
                r3 |= r2;
                let mut r0: u64 = 0x0;
                if r3 != 0x8 {
                    return r0;
                }
                let r2 = load8(r1, 23);
                if r2 != 0x6 {
                    return r0;
                }
                let mut r2 = load8(r1, 14);
                r1 = r1.wrapping_add(0xe);
                r2 &= 0xf;
                r2 <<= 0x2;
                r1 = r1.wrapping_add(offset(r2));
                r0 = 0x0;
                let mut r4 = load16(r1, 12);
                r1 = r1.wrapping_add(0x14);
                r4 >>= 0x2;
                r4 &= 0x3c;
                let mut r2 = r4;
                r2 = r2.wrapping_add(
                    i64::from(0xffffffec_u32.cast_signed()).cast_unsigned(),
                );
                let r5: u64 = 0x15;
                let mut r3: u64 = 0x0;
                if r5 > r4 {
                    return r0;
                }
                loop {
                    let mut r5 = r3;
                    r5 <<= 0x20;
                    r5 = (r5.cast_signed() >> 0x20).cast_unsigned();
                    let r4 = r1.wrapping_offset(r5.cast_signed() as isize);
                    let r5 = load8(r4, 0);
                    let r6;
                    if r5 == 0x1 {
                        r3 = r3.wrapping_add(0x1);
                        r6 = r3;
                    } else {
                        if r5 == 0x0 {
                            return r0;
                        }
                        r6 = r3;
                        if r5 == 0x5 {
                            r0 = 0x1;
                            return r0;
                        }
                    }
                    r3 = load8(r4, 1);
                    r3 = r3.wrapping_add(r6);
                    r3 <<= 0x20;
                    r3 = (r3.cast_signed() >> 0x20).cast_unsigned();
                    if r2.cast_signed() <= r3.cast_signed() {
                        return r0;
                    }
                }
            }

            holds!($name => [EBPF]);
        )+
    }

    tcp_sack! {
        tcp_sack_match: 78;
        tcp_sack_nomatch: 66;
    }
};
