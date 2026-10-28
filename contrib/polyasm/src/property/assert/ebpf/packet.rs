//! The packet: the pointers `data`, `data_end` and `data_meta` a program
//! moves and compares, the range each comparison marks on every pointer of
//! the same packet, the arithmetic the kernel admits on them and the limits
//! it keeps on their offsets, packet pointers spilled to the frame, the
//! alignment of packet accesses, the metadata in front of an XDP packet, the
//! helpers that end the packet pointers, the packet bytes handed to helpers,
//! and the legacy packet loads `LD_ABS` and `LD_IND`.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_direct_packet_access.c`: `end_pkt_start_is_allowed`,
//!   `direct_packet_access_test1` to `direct_packet_access_test3`,
//!   `direct_packet_access_test4_write`, `pkt_end_reg_good_access`,
//!   `pkt_end_reg_bad_access`, `pkt_end_reg_both_accesses`,
//!   `test8_double_test_variant_1`, `test9_double_test_variant_2`,
//!   `packet_access_test10_write_invalid`, `access_test11_shift_good_access`,
//!   `access_test12_and_good_access`, `access_test13_branches_good_access`,
//!   `_0_const_imm_good_access`, `access_test15_spill_with_xadd`,
//!   `test16_arith_on_data_end`, `packet_access_test17_pruning_alignment`,
//!   `test18_imm_pkt_ptr_1`, `test19_imm_pkt_ptr_2`, `test20_x_pkt_ptr_1` to
//!   `test24_x_pkt_ptr_5`, `test25_marking_on_good_access` to
//!   `test28_marking_on_bad_access`, `reg_pkt_end_in_subprog` with
//!   `reg_pkt_end_in_subprog__1`, `id_in_regsafe_bad_access`, the six
//!   `access_test_non_linear` programs `access_non_linear_test31` to
//!   `access_non_linear_test36`, `access_non_linear_linearized`,
//!   `pkt_range_clear_after_sub`, `pkt_range_clear_after_add`,
//!   `pkt_same_id_check_copy_load_base`,
//!   `pkt_same_id_check_base_load_via_copy`,
//!   `pkt_same_id_check_base_4_load_via_copy`, `pkt_sub_unknown_keeps_range`,
//!   `pkt_same_id_pruning`, `pkt_spilled_copy_gets_range`.
//! - `progs/verifier_xdp_direct_packet_access.c`: all eighty-three programs,
//!   `end_mangling_bad_access_1` and `end_mangling_bad_access_2`, the forty
//!   programs that compare `data + K` with `data_end`
//!   (`end_corner_case_good_access_1` to `corner_case_1_good_access_8`), the
//!   forty that compare `data_meta + K` with `data`
//!   (`data_corner_case_good_access_5` to `corner_case_1_good_access_16`), and
//!   `pkt_regsafe_class_displacement`.
//! - `progs/verifier_meta_access.c`: `meta_access_test1` to
//!   `meta_access_test12`, `meta_access_check_base_load_via_copy`.
//! - `progs/verifier_xdp.c`: `xdp_using_ifindex_from_netdev`,
//!   `xdp_store_bytes_from_ro_map`.
//! - `progs/verifier_mtu.c`: `tc_uninit_mtu`.
//! - `progs/verifier_ld_ind.c`: `ind_check_calling_conv_r1` to
//!   `ind_check_calling_conv_r5`, `ind_check_calling_conv_r7`,
//!   `ld_abs_subprog_early_exit`, `ld_ind_subprog_early_exit`,
//!   `ld_abs_subprog_both_paths_safe`, `ld_ind_subprog_both_paths_safe` with
//!   `ldabs_subprog` and `ldind_subprog`; `ld_abs_callback_reject`,
//!   `ld_ind_callback_subprog_reject`, `ld_ind_global_callback_reject` with
//!   their callbacks and local functions; `ld_ind_global_subprog_ok`;
//!   `ld_abs_void_subprog_reject`, `ld_ind_void_subprog_reject`.
//! - `progs/verifier_helper_packet_access.c`: `test1_valid_packet_ptr_range` to
//!   `to_packet_test21_wrong_reg`, all twenty-one programs.
//! - `verifier/ld_abs.c`: all seventeen programs, "ld_abs: check calling conv,
//!   r1" to "ld_abs: jump around ld_abs", the two `.fill_helper` programs among
//!   them.
//!
//! `TEST_DATA_LEN` is 64 and `ETH_HLEN` 14; `struct xdp_md` holds `data` at 0,
//! `data_end` at 4 and `data_meta` at 8, and `struct __sk_buff` `len` at 0,
//! `mark` at 8, `priority` at 32, `data` at 76 and `data_end` at 80. The
//! kernel bounds a packet offset by `MAX_PACKET_OFF` (`0xffff`), and a
//! comparison marks a range on the packet pointers of its id alone.

use core::{
    mem::MaybeUninit,
    ptr,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

use super::*;

/// `progs/verifier_direct_packet_access.c:9` to `:112`, "pkt_end - pkt_start
/// is allowed", "direct packet access: test1" to "test4 (write)": `r0 =
/// data_end - data` returned as the packet length; a 1-byte load at `data`
/// past the check `data + 8 <= data_end`; a 1-byte load at 7 and at 12 past
/// `data + 14 <= data_end`, then a pointer `data + (byte 12) * 14 + (len <<
/// 49 >> 49)` checked against `data_end` for 8 bytes before a 1-byte load at
/// 4 through it; a 4-byte load of `data` (76) in a `socket` program; and a
/// 1-byte store of `data` at `data` past the check of 8 bytes. `__success
/// __retval(TEST_DATA_LEN)`, `__success __retval(0)` (twice), `__failure
/// __msg("invalid bpf_context access off=76") __failure_unpriv` and
/// `__success __retval(0)`: the kernel ends the load of the `socket` program
/// and loads the other four.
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
    fn direct_packet_access_test2(context: &[u8; 192], packet: &[u8]) -> u64 {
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
        let mut r2 = load32(context.as_ptr(), 0);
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
    fn direct_packet_access_test3() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn direct_packet_access_test4_write(packet: &mut [u8]) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 {
            store8(r2, 0, address(r2));
        }
        0
    }

    holds!(
        end_pkt_start_is_allowed,
        direct_packet_access_test1,
        direct_packet_access_test2,
        direct_packet_access_test4_write,
        => [LinuxSafe, XDP]
    );
    breaks!(direct_packet_access_test3 => [LinuxSafe, XDP]);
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
        test9_double_test_variant_2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        pkt_end_reg_bad_access,
        pkt_end_reg_both_accesses,
        packet_access_test10_write_invalid,
        => [LinuxSafe, XDP]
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
        context: &[u8; 192],
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 {
            return 0;
        }
        let mut r3 = load32(context.as_ptr(), 8);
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
        _0_const_imm_good_access,
        => [LinuxSafe, XDP]
    );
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
        context: &[u8; 192],
        packet: &mut [u8],
    ) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r7 = load32(context.as_ptr(), 8);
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
        packet_access_test17_pruning_alignment,
        => [LinuxSafe, XDP]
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
    #[inline(never)]
    fn test18_imm_pkt_ptr_1(packet: &mut [u8]) -> u64 {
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
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0: u64 = 0xffffffff;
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
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 > r3 {
            return 0;
        }
        let r4: u64 = 0xffffffff;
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
        let r4: u64 = 0xffffffff;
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
    fn test23_x_pkt_ptr_4(context: &[u8; 192], packet: &mut [u8]) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = load32(context.as_ptr(), 8);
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
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0: u64 = 0xffffffff;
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
        test24_x_pkt_ptr_5,
        => [LinuxSafe, XDP]
    );
    breaks!(test23_x_pkt_ptr_4 => [LinuxSafe, XDP]);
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
const _: () = {
    #[inline(never)]
    fn test25_marking_on_good_access(packet: &[u8]) -> u64 {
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

    breaks!(id_in_regsafe_bad_access => [LinuxSafe, XDP]);
};

/// `progs/verifier_direct_packet_access.c:802` to `:859`, the six
/// `access_test_non_linear` programs ("direct packet access: test31
/// (non-linear, tc, too short eth)" to "test36 (non-linear,
/// cgroup_skb/ingress, long enough)") and "direct packet access: test37
/// (non-linear, linearized)": a `tc` program checks `data + 22` and a
/// `cgroup_skb/ingress` program `data + 8` against `data_end` before a
/// 1-byte load at the checked pointer less 1, returning 0, and 1 where the
/// check fails, for a linear part of `ETH_HLEN`, 1 and 22 bytes
/// (`__linear_size`); and a `tc` program with a linear part of `ETH_HLEN`
/// bytes calls `bpf_skb_pull_data(skb, 22)` before the same check of 22
/// bytes and returns the loaded byte. `__success` with `__retval(1)`,
/// `__retval(1)`, `__retval(0)`, `__retval(1)`, `__retval(1)`,
/// `__retval(0)` and `__retval(0)`: the kernel loads the seven programs,
/// `data_end` ending the linear part.
const _: () = {
    #[inline(never)]
    fn access_non_linear_test31(packet: &[u8]) -> u64 {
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
    fn access_non_linear_linearized(context: *const u8, packet: &[u8]) -> u64 {
        let r6 = context;
        let r2: u64 = 22;
        bpf_skb_pull_data(r6, low32(r2));
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 {
            return 1;
        }
        load8(r0, -1)
    }

    holds!(
        access_non_linear_test31,
        access_non_linear_test32,
        access_non_linear_test33,
        access_non_linear_test34,
        access_non_linear_test35,
        access_non_linear_test36,
        access_non_linear_linearized,
        => [LinuxSafe, XDP]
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
        pkt_range_clear_after_add,
        => [LinuxSafe, XDP]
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
        context: &[u8; 192],
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(context.as_ptr(), 8);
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
        context: &[u8; 192],
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(context.as_ptr(), 8);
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
        context: &[u8; 192],
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(context.as_ptr(), 8);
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
    fn pkt_sub_unknown_keeps_range(context: &[u8; 192], packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(context.as_ptr(), 8);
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
    fn pkt_same_id_pruning(context: &[u8; 192], packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(context.as_ptr(), 8);
        let r0 = load32(context.as_ptr(), 32);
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
    fn pkt_spilled_copy_gets_range(context: &[u8; 192], packet: &[u8]) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let mut r4 = load32(context.as_ptr(), 8);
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
        pkt_sub_unknown_keeps_range,
        => [LinuxSafe, XDP]
    );
    breaks!(
        pkt_same_id_check_base_load_via_copy,
        pkt_same_id_check_base_4_load_via_copy,
        pkt_same_id_pruning,
        pkt_spilled_copy_gets_range,
        => [LinuxSafe, XDP]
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
        end_mangling_bad_access_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_xdp_direct_packet_access.c:50` to `:883`, the forty XDP
/// programs that compare `r1 = data + K` with `r3 = data_end` ("XDP pkt
/// read, pkt_data' > pkt_end, corner case, good access" to "XDP pkt read,
/// pkt_end <= pkt_data', corner case +1, good access"): each row spells one
/// program, its line, its name, `K`, the jump `if r1 OP r3 goto l0` or `if
/// r3 OP r1 goto l0` as the source spells it, the load (`*(u32 *)(r1 - 5)`
/// or `*(u64 *)(r1 - K')`) and its verdict. A `fallthrough` row loads on the
/// side the jump falls through (`if ... goto l0; LOAD; l0:`), a `taken` row
/// on the side the jump takes (`if ... goto l0; goto l1; l0: LOAD; l1:`), and
/// a `joined` row past the join of both sides (`if ... goto l0; l0: LOAD`);
/// each returns 0. Every program carries `__flag(BPF_F_ANY_ALIGNMENT)`; the
/// `holds` rows carry `__success __retval(0)`, and the `breaks` rows
/// `__failure __msg("R1 {{min|max}} value is outside of the allowed memory
/// range")` for a load the comparison bounds short and `__failure
/// __msg("R1 offset is outside of the packet")` for a load on a side the
/// comparison leaves unbounded: the kernel loads the twenty `holds`
/// programs and ends the load of the twenty `breaks` programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro jump {
        (r1 $op:tt r3, $r1:ident, $r3:ident) => {
            $r1 $op $r3
        },
        (r3 $op:tt r1, $r1:ident, $r3:ident) => {
            $r3 $op $r1
        },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro fallthrough($(
        $line:literal $name:ident => $k:literal, $lhs:ident $op:tt $rhs:ident,
        $load:ident $off:literal, $verdict:ident;
    )+) {
        $(
            #[inline(never)]
            fn $name(packet: &[u8]) -> u64 {
                let packet = packet.as_ptr_range();
                let r2 = packet.start;
                let r3 = packet.end;
                let r1 = r2.wrapping_add($k);
                'l0: {
                    if jump!($lhs $op $rhs, r1, r3) {
                        break 'l0;
                    }
                    let _r0 = $load(r1, $off);
                }
                0
            }

            $verdict!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro taken($(
        $line:literal $name:ident => $k:literal, $lhs:ident $op:tt $rhs:ident,
        $load:ident $off:literal, $verdict:ident;
    )+) {
        $(
            #[inline(never)]
            fn $name(packet: &[u8]) -> u64 {
                let packet = packet.as_ptr_range();
                let r2 = packet.start;
                let r3 = packet.end;
                let r1 = r2.wrapping_add($k);
                if jump!($lhs $op $rhs, r1, r3) {
                    let _r0 = $load(r1, $off);
                }
                0
            }

            $verdict!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro joined($(
        $line:literal $name:ident => $k:literal, $lhs:ident $op:tt $rhs:ident,
        $load:ident $off:literal, $verdict:ident;
    )+) {
        $(
            #[inline(never)]
            fn $name(packet: &[u8]) -> u64 {
                let packet = packet.as_ptr_range();
                let r2 = packet.start;
                let r3 = packet.end;
                let r1 = r2.wrapping_add($k);
                'l0: {
                    if jump!($lhs $op $rhs, r1, r3) {
                        break 'l0;
                    }
                }
                let _r0 = $load(r1, $off);
                0
            }

            $verdict!($name => [LinuxSafe, XDP]);
        )+
    }

    fallthrough! {
        50 end_corner_case_good_access_1 => 8, r1 > r3, load64 -8, holds;
        70 pkt_end_bad_access_1_1 => 8, r1 > r3, load64 -4, breaks;
        112 corner_case_1_good_access_1 => 9, r1 > r3, load64 -9, holds;
        132 corner_case_1_bad_access_1 => 7, r1 > r3, load64 -7, breaks;
        196 pkt_data_bad_access_2_1 => 8, r3 > r1, load64 -8, breaks;
        302 pkt_end_bad_access_2_2 => 8, r1 < r3, load64 -8, breaks;
        365 data_corner_case_good_access_2 => 8, r3 < r1, load64 -8, holds;
        385 pkt_data_bad_access_1_1 => 8, r3 < r1, load64 -4, breaks;
        427 corner_case_1_good_access_4 => 9, r3 < r1, load64 -9, holds;
        447 corner_case_1_bad_access_4 => 7, r3 < r1, load64 -7, breaks;
        468 data_pkt_end_good_access_2 => 8, r1 >= r3, load32 -5, holds;
        488 corner_case_1_bad_access_5 => 6, r1 >= r3, load64 -6, breaks;
        530 end_corner_case_good_access_3 => 7, r1 >= r3, load64 -7, holds;
        550 corner_case_1_good_access_5 => 8, r1 >= r3, load64 -8, holds;
        613 pkt_data_bad_access_2_3 => 8, r3 >= r1, load64 -8, breaks;
        720 pkt_end_bad_access_2_4 => 8, r1 <= r3, load64 -8, breaks;
        784 end_pkt_data_good_access_2 => 8, r3 <= r1, load32 -5, holds;
        804 corner_case_1_bad_access_8 => 6, r3 <= r1, load64 -6, breaks;
        846 data_corner_case_good_access_4 => 7, r3 <= r1, load64 -7, holds;
        866 corner_case_1_good_access_8 => 8, r3 <= r1, load64 -8, holds;
    }

    taken! {
        153 end_pkt_data_good_access_1 => 8, r3 > r1, load32 -5, holds;
        174 corner_case_1_bad_access_2 => 6, r3 > r1, load64 -6, breaks;
        217 data_corner_case_good_access_1 => 7, r3 > r1, load64 -7, holds;
        238 corner_case_1_good_access_2 => 8, r3 > r1, load64 -8, holds;
        259 data_pkt_end_good_access_1 => 8, r1 < r3, load32 -5, holds;
        280 corner_case_1_bad_access_3 => 6, r1 < r3, load64 -6, breaks;
        323 end_corner_case_good_access_2 => 7, r1 < r3, load64 -7, holds;
        344 corner_case_1_good_access_3 => 8, r1 < r3, load64 -8, holds;
        570 data_corner_case_good_access_3 => 8, r3 >= r1, load64 -8, holds;
        591 pkt_data_bad_access_1_2 => 8, r3 >= r1, load64 -4, breaks;
        634 corner_case_1_good_access_6 => 9, r3 >= r1, load64 -9, holds;
        655 corner_case_1_bad_access_6 => 7, r3 >= r1, load64 -7, breaks;
        677 end_corner_case_good_access_4 => 8, r1 <= r3, load64 -8, holds;
        698 pkt_end_bad_access_1_2 => 8, r1 <= r3, load64 -4, breaks;
        741 corner_case_1_good_access_7 => 9, r1 <= r3, load64 -9, holds;
        762 corner_case_1_bad_access_7 => 7, r1 <= r3, load64 -7, breaks;
    }

    joined! {
        91 pkt_end_bad_access_2_1 => 8, r1 > r3, load64 -8, breaks;
        406 pkt_data_bad_access_2_2 => 8, r3 < r1, load64 -8, breaks;
        509 pkt_end_bad_access_2_3 => 8, r1 >= r3, load32 -5, breaks;
        825 pkt_data_bad_access_2_4 => 8, r3 <= r1, load32 -5, breaks;
    }
};

/// `progs/verifier_xdp_direct_packet_access.c:886` to `:1719`, the forty XDP
/// programs that compare `r1 = data_meta + K` with `r3 = data` ("XDP pkt
/// read, pkt_meta' > pkt_data, corner case, good access" to "XDP pkt read,
/// pkt_data <= pkt_meta', corner case +1, good access"), in the rows and
/// shapes of the block above. Every program carries
/// `__flag(BPF_F_ANY_ALIGNMENT)`; the `holds` rows carry `__success
/// __retval(0)` and the `breaks` rows `__failure __msg("R1 {{min|max}}
/// value is outside of the allowed memory range")`: the kernel loads the
/// twenty `holds` programs and ends the load of the twenty `breaks`
/// programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro jump {
        (r1 $op:tt r3, $r1:ident, $r3:ident) => {
            $r1 $op $r3
        },
        (r3 $op:tt r1, $r1:ident, $r3:ident) => {
            $r3 $op $r1
        },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro fallthrough($(
        $line:literal $name:ident => $k:literal, $lhs:ident $op:tt $rhs:ident,
        $load:ident $off:literal, $verdict:ident;
    )+) {
        $(
            #[inline(never)]
            fn $name(buffer: &[u8], meta: usize) -> u64 {
                let r2 = buffer.as_ptr();
                let r3 = r2.wrapping_add(meta.min(buffer.len()));
                let r1 = r2.wrapping_add($k);
                'l0: {
                    if jump!($lhs $op $rhs, r1, r3) {
                        break 'l0;
                    }
                    let _r0 = $load(r1, $off);
                }
                0
            }

            $verdict!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro taken($(
        $line:literal $name:ident => $k:literal, $lhs:ident $op:tt $rhs:ident,
        $load:ident $off:literal, $verdict:ident;
    )+) {
        $(
            #[inline(never)]
            fn $name(buffer: &[u8], meta: usize) -> u64 {
                let r2 = buffer.as_ptr();
                let r3 = r2.wrapping_add(meta.min(buffer.len()));
                let r1 = r2.wrapping_add($k);
                if jump!($lhs $op $rhs, r1, r3) {
                    let _r0 = $load(r1, $off);
                }
                0
            }

            $verdict!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro joined($(
        $line:literal $name:ident => $k:literal, $lhs:ident $op:tt $rhs:ident,
        $load:ident $off:literal, $verdict:ident;
    )+) {
        $(
            #[inline(never)]
            fn $name(buffer: &[u8], meta: usize) -> u64 {
                let r2 = buffer.as_ptr();
                let r3 = r2.wrapping_add(meta.min(buffer.len()));
                let r1 = r2.wrapping_add($k);
                'l0: {
                    if jump!($lhs $op $rhs, r1, r3) {
                        break 'l0;
                    }
                }
                let _r0 = $load(r1, $off);
                0
            }

            $verdict!($name => [LinuxSafe, XDP]);
        )+
    }

    fallthrough! {
        886 data_corner_case_good_access_5 => 8, r1 > r3, load64 -8, holds;
        906 pkt_data_bad_access_1_3 => 8, r1 > r3, load64 -4, breaks;
        948 corner_case_1_good_access_9 => 9, r1 > r3, load64 -9, holds;
        968 corner_case_1_bad_access_9 => 7, r1 > r3, load64 -7, breaks;
        1032 pkt_meta_bad_access_2_1 => 8, r3 > r1, load64 -8, breaks;
        1138 pkt_data_bad_access_2_6 => 8, r1 < r3, load64 -8, breaks;
        1201 meta_corner_case_good_access_2 => 8, r3 < r1, load64 -8, holds;
        1221 pkt_meta_bad_access_1_1 => 8, r3 < r1, load64 -4, breaks;
        1263 corner_case_1_good_access_12 => 9, r3 < r1, load64 -9, holds;
        1283 corner_case_1_bad_access_12 => 7, r3 < r1, load64 -7, breaks;
        1304 meta_pkt_data_good_access_2 => 8, r1 >= r3, load32 -5, holds;
        1324 corner_case_1_bad_access_13 => 6, r1 >= r3, load64 -6, breaks;
        1366 data_corner_case_good_access_7 => 7, r1 >= r3, load64 -7, holds;
        1386 corner_case_1_good_access_13 => 8, r1 >= r3, load64 -8, holds;
        1449 pkt_meta_bad_access_2_3 => 8, r3 >= r1, load64 -8, breaks;
        1556 pkt_data_bad_access_2_8 => 8, r1 <= r3, load64 -8, breaks;
        1620 data_pkt_meta_good_access_2 => 8, r3 <= r1, load32 -5, holds;
        1640 corner_case_1_bad_access_16 => 6, r3 <= r1, load64 -6, breaks;
        1682 meta_corner_case_good_access_4 => 7, r3 <= r1, load64 -7, holds;
        1702 corner_case_1_good_access_16 => 8, r3 <= r1, load64 -8, holds;
    }

    taken! {
        989 data_pkt_meta_good_access_1 => 8, r3 > r1, load32 -5, holds;
        1010 corner_case_1_bad_access_10 => 6, r3 > r1, load64 -6, breaks;
        1053 meta_corner_case_good_access_1 => 7, r3 > r1, load64 -7, holds;
        1074 corner_case_1_good_access_10 => 8, r3 > r1, load64 -8, holds;
        1095 meta_pkt_data_good_access_1 => 8, r1 < r3, load32 -5, holds;
        1116 corner_case_1_bad_access_11 => 6, r1 < r3, load64 -6, breaks;
        1159 data_corner_case_good_access_6 => 7, r1 < r3, load64 -7, holds;
        1180 corner_case_1_good_access_11 => 8, r1 < r3, load64 -8, holds;
        1406 meta_corner_case_good_access_3 => 8, r3 >= r1, load64 -8, holds;
        1427 pkt_meta_bad_access_1_2 => 8, r3 >= r1, load64 -4, breaks;
        1470 corner_case_1_good_access_14 => 9, r3 >= r1, load64 -9, holds;
        1491 corner_case_1_bad_access_14 => 7, r3 >= r1, load64 -7, breaks;
        1513 data_corner_case_good_access_8 => 8, r1 <= r3, load64 -8, holds;
        1534 pkt_data_bad_access_1_4 => 8, r1 <= r3, load64 -4, breaks;
        1577 corner_case_1_good_access_15 => 9, r1 <= r3, load64 -9, holds;
        1598 corner_case_1_bad_access_15 => 7, r1 <= r3, load64 -7, breaks;
    }

    joined! {
        927 pkt_data_bad_access_2_5 => 8, r1 > r3, load64 -8, breaks;
        1242 pkt_meta_bad_access_2_2 => 8, r3 < r1, load64 -8, breaks;
        1345 pkt_data_bad_access_2_7 => 8, r1 >= r3, load32 -5, breaks;
        1661 pkt_meta_bad_access_2_4 => 8, r3 <= r1, load32 -5, breaks;
    }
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
        context: &[u8; 24],
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r8 = packet.end;
        let r9 = packet.start;
        let mut r4 = load32(context.as_ptr(), 16);
        r4 &= 15;
        let r0 = load32(context.as_ptr(), 12);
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

    breaks!(pkt_regsafe_class_displacement => [LinuxSafe, XDP]);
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
    fn meta_access_test5(
        context: *const u8,
        buffer: &[u8],
        meta: usize,
    ) -> u64 {
        let r3 = buffer.as_ptr();
        let r4 = r3.wrapping_add(meta.min(buffer.len()));
        let r0 = r3.wrapping_add(8);
        if r0 <= r4 {
            let r2: u64 = (-8_i64).cast_unsigned();
            bpf_xdp_adjust_meta(context, low32(r2).cast_signed());
            let _r0 = ended();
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

    holds!(meta_access_test1 => [LinuxSafe, XDP]);
    breaks!(
        meta_access_test2,
        meta_access_test3,
        meta_access_test4,
        meta_access_test5,
        meta_access_test6,
        => [LinuxSafe, XDP]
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
        r0: u32,
    ) -> u64 {
        let mut r4 = u64::from(r0);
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
        meta_access_test12,
        => [LinuxSafe, XDP]
    );
    breaks!(
        meta_access_test9,
        meta_access_test10,
        meta_access_check_base_load_via_copy,
        => [LinuxSafe, XDP]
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
    fn xdp_using_ifindex_from_netdev(context: &[u8; 24]) -> u64 {
        let mut r0: u64 = 0;
        let r2 = load32(context.as_ptr(), 12);
        if r2 >= 1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn xdp_store_bytes_from_ro_map(
        context: *const u8,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let r6 = context;
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r6;
        let r2: u64 = 0;
        let r4: u64 = 8;
        bpf_xdp_store_bytes(r1, low32(r2), r0.as_ptr(), low32(r4))
            .cast_unsigned()
    }

    holds!(
        xdp_using_ifindex_from_netdev,
        xdp_store_bytes_from_ro_map,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_mtu.c:7`, `tc_uninit_mtu` ("uninit/mtu: write
/// rejected"): a `tc/ingress` program hands `bpf_check_mtu` the 4 bytes of
/// the local `mtu`, unwritten, as `mtu_len`, which the helper reads, and
/// returns `TCX_PASS`. `__success __caps_unpriv(CAP_BPF|CAP_NET_ADMIN)
/// __failure_unpriv __msg_unpriv("invalid read from stack")`: the kernel
/// loads the program for the privileged loader and ends its load for the
/// loader that lacks `CAP_PERFMON`.
const _: () = {
    #[inline(never)]
    fn tc_uninit_mtu(ctx: *const u8) -> u64 {
        let mut mtu = MaybeUninit::<u32>::uninit();
        bpf_check_mtu(ctx, 0, mtu.as_mut_ptr(), 0, 0);
        0
    }

    breaks!(tc_uninit_mtu => [LinuxSafe, XDP]);
};

/// `progs/verifier_ld_ind.c:9` to `:104`, "ld_ind: check calling conv, r1"
/// to "... r5" and "... r7": a `socket` program writes 1 into `r1` to `r5`
/// or `r7`, loads 4 bytes at that register plus `-0x200000` (`LD_IND`) and
/// returns the register. `__failure __msg("R1 !read_ok")` to `__msg("R5
/// !read_ok")`, each with `__failure_unpriv`, and `__success __success_unpriv
/// __retval(1)` for `r7`: the kernel ends the load of the first five
/// programs, the load leaving `r1` to `r5` unwritten, and loads the sixth.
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

    holds!(ind_check_calling_conv_r7 => [LinuxSafe, XDP]);
    breaks!(
        ind_check_calling_conv_r1,
        ind_check_calling_conv_r2,
        ind_check_calling_conv_r3,
        ind_check_calling_conv_r4,
        ind_check_calling_conv_r5,
        => [LinuxSafe, XDP]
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
        ld_ind_subprog_both_paths_safe,
        => [LinuxSafe, XDP]
    );
    breaks!(
        ld_abs_subprog_early_exit,
        ld_ind_subprog_early_exit,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ld_ind.c:197` to `:283`, the legacy loads a `bpf_loop`
/// callback reaches: "ld_abs: reject in callback" (the callback
/// `ld_abs_callback` fills `r6` from its context and loads 4 bytes at 0),
/// "ld_ind: reject in callback subprog" (the callback `ld_ind_callback`
/// calls `ld_ind_callback_subprog`, which loads 4 bytes at `r7 + 0`) and
/// "ld_ind: reject in callback global subprog" (the callback
/// `ld_ind_global_callback` calls the global `ld_ind_global`, whose static
/// `ld_ind_global_static` loads 4 bytes at `r7 + 0` and returns
/// `skb->mark`); each main program hands `bpf_loop` one iteration and the
/// address of its context. `__failure __msg("cannot use BPF_LD_[ABS|IND]
/// within callback")` (three times): the kernel ends the load of the three
/// programs.
const _: () = {
    #[inline(never)]
    extern "C" fn ld_abs_callback(_r1: u64, r2: *mut u8) -> i64 {
        let _r6 = load64(r2, 0);
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn ld_abs_callback_reject(skb: *const u8) -> u64 {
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
    fn ld_ind_callback_subprog_reject(skb: *const u8) -> u64 {
        let mut skb = skb;
        bpf_loop(1, ld_ind_callback, ptr::from_mut(&mut skb).cast(), 0);
        0
    }

    #[inline(never)]
    fn ld_ind_global_static(skb: *const u8) -> u64 {
        let _r7: u64 = 0;
        let _r0 = ended();
        load32(skb, 8)
    }

    #[inline(never)]
    fn ld_ind_global(skb: *const u8) -> u64 {
        ld_ind_global_static(skb)
    }

    #[inline(never)]
    extern "C" fn ld_ind_global_callback(_index: u64, ctx: *mut u8) -> i64 {
        // SAFETY: `ctx` addresses the frame slot of the context pointer the
        // main program hands to `bpf_loop`.
        let skb = unsafe { ctx.cast::<*const u8>().read() };
        ld_ind_global(skb);
        0
    }

    #[inline(never)]
    fn ld_ind_global_callback_reject(skb: *const u8) -> u64 {
        let mut skb = skb;
        bpf_loop(1, ld_ind_global_callback, ptr::from_mut(&mut skb).cast(), 0);
        0
    }

    breaks!(
        ld_abs_callback_reject,
        ld_ind_callback_subprog_reject,
        ld_ind_global_callback_reject,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ld_ind.c:252` to `:292`, "ld_ind: allow in non-callback
/// global subprog": the main program returns the global `ld_ind_global`,
/// whose static `ld_ind_global_static` loads 4 bytes at `r7 + 0` (`r7 = 0`)
/// and returns `skb->mark` (8). `__success`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn ld_ind_global_static(skb: &[u8; 192], packet: &[u8]) -> u64 {
        let r7: u64 = 0;
        let off = low32(r7).cast_signed().wrapping_add(0);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        load32(skb.as_ptr(), 8)
    }

    #[inline(never)]
    fn ld_ind_global(skb: &[u8; 192], packet: &[u8]) -> u64 {
        ld_ind_global_static(skb, packet)
    }

    #[inline(never)]
    fn ld_ind_global_subprog_ok(skb: &[u8; 192], packet: &[u8]) -> u64 {
        ld_ind_global(skb, packet)
    }

    holds!(ld_ind_global_subprog_ok => [LinuxSafe, XDP]);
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
        ld_ind_void_subprog_reject,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ld_abs.c:1` to `:72`, "ld_abs: check calling conv, r1" to "...
/// r5" and "... r7": a `socket` program writes 0 into `r1` to `r5` or `r7`,
/// loads 4 bytes at `-0x200000` (`LD_ABS`) and returns the register.
/// `.errstr = "R1 !read_ok"` to `"R5 !read_ok"`, `.result = REJECT`, and
/// `.result = ACCEPT` for `r7`: the kernel ends the load of the first five
/// programs and loads the sixth.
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

    holds!(ld_abs_check_calling_conv_r7 => [LinuxSafe, XDP]);
    breaks!(
        ld_abs_check_calling_conv_r1,
        ld_abs_check_calling_conv_r2,
        ld_abs_check_calling_conv_r3,
        ld_abs_check_calling_conv_r4,
        ld_abs_check_calling_conv_r5,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ld_abs.c:73` to `:119` and `:249` to `:276`, "ld_abs: tests on
/// r6 and skb data reload helper", "ld_abs: invalid op 1", "ld_abs: invalid
/// op 2" and "ld_abs: vlan + abs, test 2": 1-, 2- and 4-byte `LD_ABS` at 0,
/// `bpf_skb_vlan_push(skb, 1, 2)` with the context moved through `r7`, the
/// three loads once more and `r0 = 42` (the first and the fourth program,
/// both `BPF_PROG_TYPE_SCHED_CLS`); an 8-byte `LD_ABS` at 0; and `w0 = 256`
/// before an 8-byte `LD_IND` at `r0 + 0`. `.result = ACCEPT, .retval = 42`
/// (twice) and `.result = REJECT, .errstr = "unknown opcode"` (twice): the
/// kernel loads the first and the fourth program and ends the load of the
/// second and the third.
const _: () = {
    #[inline(never)]
    fn ld_abs_tests_on_r6_and_skb_data_reload_helper(
        context: *const u8,
        packet: &[u8],
    ) -> u64 {
        let r6 = context;
        let Some(_r0) = legacy_load::<1>(packet, 0) else {
            return 0;
        };
        let Some(_r0) = legacy_load::<2>(packet, 0) else {
            return 0;
        };
        let Some(_r0) = legacy_load::<4>(packet, 0) else {
            return 0;
        };
        let r7 = r6;
        let _r6: u64 = 0;
        let r1 = r7;
        let r2: u64 = 1;
        let r3: u64 = 2;
        bpf_skb_vlan_push(r1, low16(r2), low16(r3));
        let _r6 = r7;
        let Some(_r0) = legacy_load::<1>(packet, 0) else {
            return 0;
        };
        let Some(_r0) = legacy_load::<2>(packet, 0) else {
            return 0;
        };
        let Some(_r0) = legacy_load::<4>(packet, 0) else {
            return 0;
        };
        42
    }

    #[inline(never)]
    fn ld_abs_invalid_op_1() -> u64 {
        ended()
    }

    #[inline(never)]
    fn ld_abs_invalid_op_2() -> u64 {
        let _r0: u64 = 256;
        ended()
    }

    #[inline(never)]
    fn ld_abs_vlan_abs_test_2(context: *const u8, packet: &[u8]) -> u64 {
        let r6 = context;
        let Some(_r0) = legacy_load::<1>(packet, 0) else {
            return 0;
        };
        let Some(_r0) = legacy_load::<2>(packet, 0) else {
            return 0;
        };
        let Some(_r0) = legacy_load::<4>(packet, 0) else {
            return 0;
        };
        let r7 = r6;
        let _r6: u64 = 0;
        let r1 = r7;
        let r2: u64 = 1;
        let r3: u64 = 2;
        bpf_skb_vlan_push(r1, low16(r2), low16(r3));
        let _r6 = r7;
        let Some(_r0) = legacy_load::<1>(packet, 0) else {
            return 0;
        };
        let Some(_r0) = legacy_load::<2>(packet, 0) else {
            return 0;
        };
        let Some(_r0) = legacy_load::<4>(packet, 0) else {
            return 0;
        };
        42
    }

    holds!(
        ld_abs_tests_on_r6_and_skb_data_reload_helper,
        ld_abs_vlan_abs_test_2,
        => [LinuxSafe, XDP]
    );
    breaks!(ld_abs_invalid_op_1, ld_abs_invalid_op_2 => [LinuxSafe, XDP]);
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
        ld_abs_div_abs_test_4,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ld_abs.c:238` and `:277`, "ld_abs: vlan + abs, test 1" and
/// "ld_abs: jump around ld_abs", the programs `bpf_fill_ld_abs_vlan_push_pop`
/// and `bpf_fill_jump_around_ld_abs` of `test_verifier.c` fill, each
/// `BPF_PROG_TYPE_SCHED_CLS`: five rounds of 51 copies of a 1-byte `LD_ABS`
/// at 0 compared with `0x34` (`w0`) and `bpf_skb_vlan_push(skb, 1, 2)`
/// compared with 0, then 51 copies of the same load and `bpf_skb_vlan_pop`,
/// every failed comparison jumping to the exit with `w0 = 0`, followed by
/// 26644 copies of `r0 = 0xbef` up to `len - 3` (`len = (1 << 15) - 51 * 2
/// * 5 * 6`) and the jump over the error exit; and a 1-byte `LD_ABS` at 0
/// whose answer 10 jumps to the exit past 4677 copies of a 1-byte `LD_ABS`
/// at 1 (`len = (1 << 15) / 7`). `.result = ACCEPT` with `.retval = 0xbef`
/// and `.retval = 10`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn ld_abs_vlan_abs_test_1(context: *const u8, packet: &[u8]) -> u64 {
        let r6 = context;
        rept!([1 0 1]
            rept!([1 1 0 0 1 1]
                let Some(r0) = legacy_load::<1>(packet, 0) else {
                    return 0;
                };
                if low32(r0) != 0x34 {
                    return 0;
                }
                let r1 = r6;
                let r2: u64 = 1;
                let r3: u64 = 2;
                let r0 = bpf_skb_vlan_push(r1, low16(r2), low16(r3));
                if r0 != 0 {
                    return 0;
                }
            );
            rept!([1 1 0 0 1 1]
                let Some(r0) = legacy_load::<1>(packet, 0) else {
                    return 0;
                };
                if low32(r0) != 0x34 {
                    return 0;
                }
                let r1 = r6;
                let r0 = bpf_skb_vlan_pop(r1);
                if r0 != 0 {
                    return 0;
                }
            );
        );
        rept!([1 1 0 0 1 0 0 0 0 0 0 1 0 1 1]
            let _r0: u64 = 0xbef;
        );
        let r0: u64 = 0xbef;
        r0
    }

    #[inline(never)]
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
        ld_abs_vlan_abs_test_1,
        ld_abs_jump_around_ld_abs,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_helper_packet_access.c:15` to `:257`, the packet as the
/// key and the value of the 8-byte map `map_hash_8b` ("helper access
/// to packet: test1, valid packet_ptr range" to "test10, cls packet_ptr
/// with too short range"), test1 to test5 in an XDP program and test6 to
/// test10 in a `tc` program: `bpf_map_update_elem(map, data, data, 0)` past
/// the check `data + 8 <= data_end`; `bpf_map_lookup_elem(map, data)`
/// unchecked; the lookup at `data + (byte 0)` past the check of 8
/// bytes there; the lookup on the side where the check `data + 4 <=
/// data_end` fails; and the lookup at `data + 1` past the check of 7 bytes
/// there; each returns 0. `__success __retval(0)` for test1, test3, test6
/// and test8, and `__failure __msg("invalid access to packet")` for the
/// other six: the kernel loads four programs and ends the load of six.
const _: () = {
    #[inline(never)]
    fn test1_valid_packet_ptr_range(
        packet: &[u8],
        map_hash_8b: *const u8,
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r1 = r2.wrapping_add(8);
        if r1 <= r3 {
            let r1 = map_hash_8b;
            let r3 = r2;
            let r4: u64 = 0;
            bpf_map_update_elem(r1, r2, r3, r4);
        }
        0
    }

    #[inline(never)]
    fn packet_test2_unchecked_packet_ptr(
        packet: &[u8],
        map_hash_8b: *const u8,
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r1 = map_hash_8b;
        bpf_map_lookup_elem(r1, r2);
        0
    }

    #[inline(never)]
    fn to_packet_test3_variable_add(
        packet: &[u8],
        map_hash_8b: *const u8,
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r4 = r2.wrapping_add(8);
        if r4 > r3 {
            return 0;
        }
        let r5 = load8(r2, 0);
        let r4 = r2.wrapping_add(offset(r5));
        let r5 = r4.wrapping_add(8);
        if r5 <= r3 {
            let r1 = map_hash_8b;
            let r2 = r4;
            bpf_map_lookup_elem(r1, r2);
        }
        0
    }

    #[inline(never)]
    fn packet_ptr_with_bad_range_1(
        packet: &[u8],
        map_hash_8b: *const u8,
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r4 = r2.wrapping_add(4);
        if r4 <= r3 {
            return 0;
        }
        let r1 = map_hash_8b;
        bpf_map_lookup_elem(r1, r2);
        0
    }

    #[inline(never)]
    fn ptr_with_too_short_range_1(
        packet: &[u8],
        map_hash_8b: *const u8,
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r2 = packet.start;
        let r3 = packet.end;
        r2 = r2.wrapping_add(1);
        let r4 = r2.wrapping_add(7);
        if r4 <= r3 {
            let r1 = map_hash_8b;
            bpf_map_lookup_elem(r1, r2);
        }
        0
    }

    #[inline(never)]
    fn cls_valid_packet_ptr_range(
        packet: &[u8],
        map_hash_8b: *const u8,
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r1 = r2.wrapping_add(8);
        if r1 <= r3 {
            let r1 = map_hash_8b;
            let r3 = r2;
            let r4: u64 = 0;
            bpf_map_update_elem(r1, r2, r3, r4);
        }
        0
    }

    #[inline(never)]
    fn test7_cls_unchecked_packet_ptr(
        packet: &[u8],
        map_hash_8b: *const u8,
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r1 = map_hash_8b;
        bpf_map_lookup_elem(r1, r2);
        0
    }

    #[inline(never)]
    fn packet_test8_cls_variable_add(
        packet: &[u8],
        map_hash_8b: *const u8,
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r4 = r2.wrapping_add(8);
        if r4 > r3 {
            return 0;
        }
        let r5 = load8(r2, 0);
        let r4 = r2.wrapping_add(offset(r5));
        let r5 = r4.wrapping_add(8);
        if r5 <= r3 {
            let r1 = map_hash_8b;
            let r2 = r4;
            bpf_map_lookup_elem(r1, r2);
        }
        0
    }

    #[inline(never)]
    fn packet_ptr_with_bad_range_2(
        packet: &[u8],
        map_hash_8b: *const u8,
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r4 = r2.wrapping_add(4);
        if r4 <= r3 {
            return 0;
        }
        let r1 = map_hash_8b;
        bpf_map_lookup_elem(r1, r2);
        0
    }

    #[inline(never)]
    fn ptr_with_too_short_range_2(
        packet: &[u8],
        map_hash_8b: *const u8,
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r2 = packet.start;
        let r3 = packet.end;
        r2 = r2.wrapping_add(1);
        let r4 = r2.wrapping_add(7);
        if r4 <= r3 {
            let r1 = map_hash_8b;
            bpf_map_lookup_elem(r1, r2);
        }
        0
    }

    holds!(
        test1_valid_packet_ptr_range,
        to_packet_test3_variable_add,
        cls_valid_packet_ptr_range,
        packet_test8_cls_variable_add,
        => [LinuxSafe, XDP]
    );
    breaks!(
        packet_test2_unchecked_packet_ptr,
        packet_ptr_with_bad_range_1,
        ptr_with_too_short_range_1,
        test7_cls_unchecked_packet_ptr,
        packet_ptr_with_bad_range_2,
        ptr_with_too_short_range_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_helper_packet_access.c:259` to `:550`, the packet
/// handed to the helpers of a `tc` program ("helper access to packet:
/// test11, cls unsuitable helper 1" to "test21, wrong reg"), each past the
/// check `data + 1 + 7 <= data_end` (`data + 8` for test12):
/// `bpf_skb_store_bytes(skb, 0, data + 8, 42, 0)` and
/// `bpf_skb_load_bytes(skb, 0, data, 4)`, which take frame and map memory
/// alone; and `bpf_csum_diff(from, size, 0, 0, 0)` with `from = data + 1` and
/// `size = 4` (test13), `from = data + 8 - 4` (test14), `from = data + 8 - 12`
/// (test15), `size = 8` (test16), `size = -9` (test17), `size = ~0`
/// (test18), `size = 0` (test19), `from = data_end` (test20) and `from =
/// data + 8` (test21, whose exit on the failed check returns `r0` unwritten).
/// `__failure __msg("helper access to the packet")` (twice), `__success
/// __retval(0)` (twice), `__failure` with `__msg("R1 min value is
/// negative")`, `__msg("invalid access to packet")`, `__msg("R2 min value is
/// negative")` (twice), `__success __retval(0)`, `__failure __msg("R1
/// type=pkt_end expected=fp")` and `__failure __msg("invalid access to
/// packet")`: the kernel loads test13, test14 and test19 and ends the load
/// of the other eight.
const _: () = {
    #[inline(never)]
    fn test11_cls_unsuitable_helper_1(
        context: *const u8,
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let mut r6 = packet.start;
        let r7 = packet.end;
        r6 = r6.wrapping_add(1);
        let r3 = r6.wrapping_add(7);
        if r3 <= r7 {
            let r2: u64 = 0;
            let r4: u64 = 42;
            let r5: u64 = 0;
            bpf_skb_store_bytes(context, low32(r2), r3, low32(r4), r5);
        }
        0
    }

    #[inline(never)]
    fn test12_cls_unsuitable_helper_2(
        context: *const u8,
        packet: &mut [u8],
    ) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let mut r6 = packet.start;
        let r7 = packet.end;
        let r3 = r6;
        r6 = r6.wrapping_add(8);
        if r6 <= r7 {
            let r2: u64 = 0;
            let r4: u64 = 4;
            bpf_skb_load_bytes(context, low32(r2), r3, low32(r4));
        }
        0
    }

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
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
                low32(r4),
                low32(r5),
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
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
                low32(r4),
                low32(r5),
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
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
                low32(r4),
                low32(r5),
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
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
                low32(r4),
                low32(r5),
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
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
                low32(r4),
                low32(r5),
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
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
                low32(r4),
                low32(r5),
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
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
                low32(r4),
                low32(r5),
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
                low32(r2),
                ptr::with_exposed_provenance(offset(r3)),
                low32(r4),
                low32(r5),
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
            return ended();
        }
        let r2: u64 = 4;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            low32(r2),
            ptr::with_exposed_provenance(offset(r3)),
            low32(r4),
            low32(r5),
        );
        0
    }

    holds!(
        packet_test13_cls_helper_ok,
        test14_cls_helper_ok_sub,
        test19_cls_helper_range_zero,
        => [LinuxSafe, XDP]
    );
    breaks!(
        test11_cls_unsuitable_helper_1,
        test12_cls_unsuitable_helper_2,
        test15_cls_helper_fail_sub,
        cls_helper_fail_range_1,
        cls_helper_fail_range_2,
        cls_helper_fail_range_3,
        test20_pkt_end_as_input,
        to_packet_test21_wrong_reg,
        => [LinuxSafe, XDP]
    );
};
