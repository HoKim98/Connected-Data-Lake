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
//! - `progs/skb_pkt_end.c`, with the verdict `prog_tests/test_skb_pkt_end.c`
//!   states on its `__open_and_load`: `main_prog`.
//! - `progs/test_xdp_adjust_tail_grow.c` and
//!   `progs/test_xdp_adjust_tail_shrink.c`, with the verdicts
//!   `prog_tests/xdp_adjust_tail.c` states on their loads:
//!   `_xdp_adjust_tail_grow`, `_xdp_adjust_tail_shrink`.
//! - `progs/test_xdp_context_test_run.c`, with the verdict
//!   `prog_tests/xdp_context_test_run.c` states on its `__open_and_load`:
//!   `xdp_context`.
//! - `progs/test_xdp_update_frags.c`, with the verdict
//!   `prog_tests/xdp_adjust_frags.c` states on its load: `xdp_adjust_frags`.
//! - `progs/test_xdp_pull_data.c`, with the verdict
//!   `prog_tests/xdp_pull_data.c` states on its `__open_and_load`:
//!   `xdp_find_sizes`, `xdp_pull_data_prog`.
//! - `progs/test_xdp_link.c` and `progs/xdp_dummy.c`, with the verdicts
//!   `prog_tests/xdp_link.c` and `prog_tests/fexit_bpf2bpf.c` state on their
//!   `__open_and_load`: `xdp_handler`, `tc_handler`, `xdp_dummy_prog`,
//!   `__x64_sys_nop`.
//! - `progs/test_xdp_with_devmap_helpers.c`,
//!   `progs/test_xdp_with_devmap_frags_helpers.c` and
//!   `progs/test_xdp_devmap_tailcall.c`, with the verdicts
//!   `prog_tests/xdp_devmap_attach.c` states on their loads: `xdp_redir_prog`,
//!   `xdp_dummy_prog`, `xdp_dummy_dm`, `xdp_dummy_dm_frags`; `xdp_dummy_dm`,
//!   `xdp_dummy_dm_frags`; `xdp_devmap`, `xdp_entry` and the three loads
//!   `xdp_devmap_tailcall_0_0`, `xdp_devmap_tailcall_devmap_0`,
//!   `xdp_devmap_tailcall_0_devmap`.
//! - `progs/test_xdp_with_cpumap_helpers.c` and
//!   `progs/test_xdp_with_cpumap_frags_helpers.c`, with the verdicts
//!   `prog_tests/xdp_cpumap_attach.c` states on their `__open_and_load`:
//!   `xdp_redir_prog`, `xdp_dummy_prog`, `xdp_dummy_cm`, `xdp_dummy_cm_frags`;
//!   `xdp_dummy_cm`, `xdp_dummy_cm_frags`.
//! - `progs/tc_dummy.c`, `progs/xdp_tx.c`, `progs/test_tc_qevent.c`,
//!   `progs/xdp_metadata2.c`, `progs/tc_bpf2bpf.c`, `progs/test_lwt_reroute.c`,
//!   `progs/xfrm_info.c`, `progs/test_xdp_attach_fail.c`,
//!   `progs/test_dst_clear.c`, `progs/decap_sanity.c`,
//!   `progs/test_xdp_bpf2bpf.c`, `progs/test_tc_peer.c` and
//!   `progs/test_lwt_redirect.c`, with the verdicts `prog_tests/tailcalls.c`,
//!   `prog_tests/test_xdp_veth.c`, `prog_tests/xdp_bonding.c`,
//!   `prog_tests/tc_qevent.c`, `prog_tests/xdp_metadata.c`,
//!   `prog_tests/lwt_reroute.c`, `prog_tests/xfrm_info.c`,
//!   `prog_tests/xdp_attach.c`, `prog_tests/test_dst_clear.c`,
//!   `prog_tests/decap_sanity.c`, `prog_tests/xdp_bpf2bpf.c`,
//!   `prog_tests/tc_redirect.c` and `prog_tests/lwt_redirect.c` state on their
//!   loads: `entry`; `xdp_tx`; `qevent_redirect_verdict`,
//!   `qevent_redirect_helper`; `freplace_rx`; `entry_tc` with the global
//!   `subprog_tc`; `test_lwt_reroute`; `set_xfrm_info`, `get_xfrm_info`;
//!   `tp__xdp__bpf_xdp_link_attach_failed`; `dst_clear`; `decap_sanity`;
//!   `trace_on_entry`, `trace_on_exit`; `tc_chk`, `tc_dst`, `tc_src`,
//!   `tc_dst_ing`, `tc_src_ing`, `tc_dst_l3`, `tc_src_l3`;
//!   `test_lwt_redirect_in`, `test_lwt_redirect_out`,
//!   `test_lwt_redirect_out_nomac`, `test_lwt_redirect_in_nomac`.
//! - `progs/ip_check_defrag.c`, `progs/test_tc_change_tail.c`,
//!   `progs/test_tc_edt.c`, `progs/xdp_redirect_multi_kern.c`,
//!   `progs/xdp_redirect_map.c`, `progs/icmp_send.c`, `progs/test_tc_link.c`,
//!   `progs/xdp_metadata.c`, `progs/xsk_xdp_progs.c`,
//!   `progs/test_xdp_do_redirect.c` and `progs/test_tc_change_tail_pmtu.c`,
//!   with the verdicts `prog_tests/ip_check_defrag.c`,
//!   `prog_tests/tc_change_tail.c`, `prog_tests/test_tc_edt.c`,
//!   `prog_tests/test_xdp_veth.c`, `prog_tests/icmp_send_kfunc.c`,
//!   `prog_tests/tc_links.c`, `prog_tests/xdp_metadata.c`,
//!   `prog_tests/test_xsk.c`, `prog_tests/xdp_do_redirect.c` and
//!   `prog_tests/tc_change_tail_pmtu.c` state on their loads: `defrag`;
//!   `change_tail`; `tc_prog`; `xdp_redirect_map_multi_prog`,
//!   `xdp_redirect_map_all_prog`, `xdp_devmap_prog`; `xdp_redirect_map_0` to
//!   `xdp_redirect_map_2`, `xdp_count_0` to `xdp_count_2`, `store_mac_1`,
//!   `store_mac_2`; `egress`, `recursion`; `tc1` to `tc8`; `rx`, `redirect`;
//!   `xsk_def_prog`, `xsk_xdp_drop`, `xsk_xdp_populate_metadata`,
//!   `xsk_xdp_shared_umem`, `xsk_xdp_adjust_tail`; `xdp_redirect`,
//!   `xdp_count_pkts`, `xdp_redirect_to_111`, `xdp_redirect_to_222`,
//!   `tc_count_pkts`; `change_tail_icmp`.
//! - `progs/test_tc_neigh.c`, `progs/test_tc_neigh_fib.c`,
//!   `progs/test_pkt_access.c`, `progs/xdp_flowtable.c` and `progs/test_xdp.c`,
//!   with the verdicts `prog_tests/tc_redirect.c`, `prog_tests/dynptr.c`,
//!   `prog_tests/kfree_skb.c`, `prog_tests/prog_run_opts.c`,
//!   `prog_tests/xdp_flowtable.c`, `prog_tests/xdp.c`,
//!   `prog_tests/xdp_attach.c` and `prog_tests/xdp_bpf2bpf.c` state on their
//!   loads: `tc_chk`, `tc_dst`, `tc_src` of each `tc_neigh` object;
//!   `test_pkt_access` with its subprograms; `xdp_flowtable_do_lookup`;
//!   `_xdp_tx_iptunnel`.
//! - `progs/xdp_hw_metadata.c`, `progs/xdp_features.c` and
//!   `progs/xdp_synproxy_kern.c`, with the verdicts the tools
//!   `xdp_hw_metadata.c`, `xdp_features.c` (run by `test_xdp_features.sh`) and
//!   `xdp_synproxy.c` (run by `prog_tests/xdp_synproxy.c`) state on their
//!   loads: `rx`; `xdp_tester_check_tx`, `xdp_tester_check_rx`, `xdp_do_pass`,
//!   `xdp_do_drop`, `xdp_do_aborted`, `xdp_do_tx`, `xdp_do_redirect`,
//!   `xdp_exception`, `tp_xdp_cpumap_kthread`, `xdp_do_redirect_cpumap`;
//!   `syncookie_xdp`, `syncookie_tc`.
//! - `progs/test_xdp_loop.c` and `progs/test_seg6_loop.c`, with the verdicts
//!   `prog_tests/bpf_verif_scale.c` states on their loads: `_xdp_tx_iptunnel`;
//!   `__add_egr_x`.
//! - `progs/test_lwt_ip_encap.c` and `progs/test_lwt_seg6local.c`, with the
//!   verdicts `prog_tests/lwt_ip_encap.c` and `prog_tests/lwt_seg6local.c`
//!   state on their loads (the `ip route add ... encap bpf` and `encap
//!   seg6local action End.BPF` routes and the skeleton load):
//!   `bpf_lwt_encap_gre`, `bpf_lwt_encap_gre6`, `bpf_lwt_encap_vxlan`,
//!   `bpf_lwt_encap_vxlan6`, `fexit_lwt_push_ip_encap` as the rows
//!   `lwt_ip_encap_vxlan_ipv4` and `lwt_ip_encap_vxlan_ipv6`; `__encap_srh`,
//!   `__add_egr_x`, `__pop_egr`, `__inspect_t`.
//! - `progs/test_xdp_dynptr.c`, `progs/test_xdp_vlan.c`, `progs/xdpwall.c`,
//!   `progs/test_xdp_meta.c` and `progs/test_xdp_noinline.c`, with the verdicts
//!   `prog_tests/xdp_attach.c`, `prog_tests/xdp_vlan.c`,
//!   `prog_tests/xdpwall.c`, `prog_tests/xdp_context_test_run.c` and
//!   `prog_tests/xdp_noinline.c` state on their loads: `_xdp_tx_iptunnel`;
//!   `xdp_drop_vlan_4011`, `xdp_vlan_change`, `xdp_vlan_remove_outer`,
//!   `xdp_vlan_remove_outer2`, `tc_vlan_push`; `edgewall`; the twenty-two
//!   programs `ing_cls` to `helper_skb_change_proto`; `balancer_ingress_v4`,
//!   `balancer_ingress_v6`.
//! - `progs/test_tc_dtime.c`, `progs/test_l4lb.c`,
//!   `progs/test_l4lb_noinline.c`, `progs/test_l4lb_noinline_dynptr.c`,
//!   `progs/test_tc_tunnel.c`, `progs/test_tunnel_kern.c`,
//!   `progs/test_cls_redirect.c`, `progs/test_cls_redirect_subprogs.c` and
//!   `progs/test_cls_redirect_dynptr.c`, with the verdicts
//!   `prog_tests/tc_redirect.c`, `prog_tests/l4lb_all.c`,
//!   `prog_tests/test_tc_tunnel.c`, `prog_tests/test_tunnel.c` and
//!   `prog_tests/cls_redirect.c` state on their loads: `egress_host`,
//!   `ingress_host`, `ingress_fwdns_prio100`, `egress_fwdns_prio100`,
//!   `ingress_fwdns_prio101`, `egress_fwdns_prio101`; `balancer_ingress` of
//!   each `l4lb` object; the nineteen programs `__encap_ipip_none` to
//!   `decap_f`; the thirty-one programs `gre_set_tunnel` to
//!   `xfrm_get_state_xdp`; `cls_redirect` of each `cls_redirect` object.
//! - `progs/test_parse_tcp_hdr_opt.c` and
//!   `progs/test_parse_tcp_hdr_opt_dynptr.c`, with the verdicts
//!   `prog_tests/parse_tcp_hdr_opt.c` states on their `__open_and_load`:
//!   `xdp_ingress_v6` of each object.
//! - `progs/test_btf_skc_cls_ingress.c`, `progs/bpf_flow.c`,
//!   `progs/test_tcp_custom_syncookie.c` with
//!   `progs/test_tcp_custom_syncookie.h` and `progs/test_siphash.h`, and
//!   `progs/xdp_lb_bench.c` with `xdp_lb_bench_common.h` and
//!   `progs/bench_bpf_timing.bpf.h`, with the verdicts
//!   `prog_tests/btf_skc_cls_ingress.c`, `prog_tests/flow_dissector.c` (and
//!   `prog_tests/flow_dissector_classification.c`),
//!   `prog_tests/tcp_custom_syncookie.c` and `benchs/bench_xdp_lb.c` state on
//!   their loads: `cls_ingress`; `_dissect`, `flow_dissector_0` to
//!   `flow_dissector_5`; `tcp_custom_syncookie`; `xdp_lb_bench`.
//! - outside `tools/testing/selftests/bpf`, with the verdicts the scripts of
//!   `tools/testing/selftests/net` and `tools/testing/selftests/drivers/net`
//!   (`ip link set ... xdp`, `tc filter add ... bpf`, `bpftool prog load`, each
//!   failing the run where the load fails) state:
//!   `tools/testing/selftests/net/lib/xdp_dummy.bpf.c`: `xdp_dummy_prog`,
//!   `xdp_dummy_prog_frags`; `tools/testing/selftests/drivers/net/hw/
//!   nk_forward.bpf.c` and `nk_primary_rx_redirect.bpf.c`: `tc_redirect_peer`,
//!   `nk_primary_rx_redirect`;
//!   `tools/testing/selftests/net/lib/xdp_metadata.bpf.c`: `xdp_rss_hash`;
//!   `tools/testing/selftests/net/lib/xdp_native.bpf.c`: `xdp_prog`,
//!   `xdp_prog_frags`; `tools/testing/selftests/net/nat6to4.bpf.c`:
//!   `sched_cls_ingress6_nat_6_prog`, `sched_cls_egress4_snat4_prog`.
//!
//! `TEST_DATA_LEN` is 64 and `ETH_HLEN` 14; `struct xdp_md` holds `data` at 0,
//! `data_end` at 4 and `data_meta` at 8, and `struct __sk_buff` `len` at 0,
//! `mark` at 8, `priority` at 32, `data` at 76 and `data_end` at 80. The
//! kernel bounds a packet offset by `MAX_PACKET_OFF` (`0xffff`), and a
//! comparison marks a range on the packet pointers of its id alone.
//!
//! The family gathers, below `3rd/ubpf/tests`, the programs of the uBPF
//! suite that read the memory of `-- mem` through `r1`: `ldxb-0offset.data`,
//! `ldxb-small-offset.data`, `ldxb-large-offset.data`, the four files of
//! `tcp-port-80` (`match.data`, `nomatch.data`, `nomatch-ethertype.data`,
//! `nomatch-proto.data`) over `tcp-port-80.asm`, and the two files of
//! `tcp-sack` (`match.data` over `pkt-sack.hex`, `nomatch.data` over
//! `pkt-nosack.hex`) over `tcp-sack.asm`.

use core::{
    mem::MaybeUninit,
    ptr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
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
///
/// The unprivileged loader reads as `direct_packet_access_test3_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn end_pkt_start_is_allowed(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let r0 = packet.end;
        let r2 = packet.start;
        address(r0).wrapping_sub(address(r2))
    }

    #[inline(never)]
    fn direct_packet_access_test1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn direct_packet_access_test2(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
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
    fn direct_packet_access_test3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn direct_packet_access_test3_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn direct_packet_access_test4_write(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let packet = packet.as_mut_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 {
            store8(r2, 0, address(r2));
        }
        0
    }

    pending!(
        end_pkt_start_is_allowed,
        direct_packet_access_test1,
        direct_packet_access_test2,
        direct_packet_access_test4_write,
        => [LinuxSafe, XDP]
    );
    breaks!(
        direct_packet_access_test3,
        direct_packet_access_test3_unprivileged,
        => [LinuxSafe, XDP]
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
    fn pkt_end_reg_good_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn pkt_end_reg_bad_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn pkt_end_reg_both_accesses(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn test8_double_test_variant_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn test9_double_test_variant_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn packet_access_test10_write_invalid(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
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

    pending!(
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
    fn access_test11_shift_good_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn access_test12_and_good_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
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
    fn _0_const_imm_good_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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

    pending!(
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
    fn access_test15_spill_with_xadd(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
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
    fn test16_arith_on_data_end(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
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
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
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
    fn test18_imm_pkt_ptr_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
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
    fn test19_imm_pkt_ptr_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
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
    fn test20_x_pkt_ptr_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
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
    fn test21_x_pkt_ptr_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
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
    fn test22_x_pkt_ptr_3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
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
    fn test23_x_pkt_ptr_4(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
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
    fn test24_x_pkt_ptr_5(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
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

    pending!(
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
#[allow(
    non_snake_case,
    reason = "the programs keep the names the kernel source gives them"
)]
const _: () = {
    #[inline(never)]
    fn test25_marking_on_good_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn test26_marking_on_bad_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn test27_marking_on_good_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn test28_marking_on_bad_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn reg_pkt_end_in_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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

    pending!(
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
    fn id_in_regsafe_bad_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        r7: u64,
        r6: u64,
    ) -> u64 {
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
    fn access_non_linear_test31(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn access_non_linear_test32(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn access_non_linear_test33(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn access_non_linear_test34(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
        packet: &[u8],
    ) -> u64 {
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
    fn access_non_linear_test35(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
        packet: &[u8],
    ) -> u64 {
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
    fn access_non_linear_test36(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
        packet: &[u8],
    ) -> u64 {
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
    fn access_non_linear_linearized(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let r2: u64 = 22;
        bpf_skb_pull_data(r6, u64::from(low32(r2)));
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r0 = r2.wrapping_add(22);
        if r0 > r3 {
            return 1;
        }
        load8(r0, -1)
    }

    pending!(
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
    fn pkt_range_clear_after_sub(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn pkt_range_clear_after_add(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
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
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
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
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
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
    fn pkt_sub_unknown_keeps_range(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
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
    fn pkt_same_id_pruning(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn pkt_spilled_copy_gets_range(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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

    pending!(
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
    fn end_mangling_bad_access_1(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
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
    fn end_mangling_bad_access_2(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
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
            fn $name(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>, packet: &[u8]) -> u64 {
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
            fn $name(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>, packet: &[u8]) -> u64 {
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
            fn $name(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>, packet: &[u8]) -> u64 {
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
        50 end_corner_case_good_access_1 => 8, r1 > r3, load64 -8, pending;
        70 pkt_end_bad_access_1_1 => 8, r1 > r3, load64 -4, breaks;
        112 corner_case_1_good_access_1 => 9, r1 > r3, load64 -9, pending;
        132 corner_case_1_bad_access_1 => 7, r1 > r3, load64 -7, breaks;
        196 pkt_data_bad_access_2_1 => 8, r3 > r1, load64 -8, breaks;
        302 pkt_end_bad_access_2_2 => 8, r1 < r3, load64 -8, breaks;
        365 data_corner_case_good_access_2 => 8, r3 < r1, load64 -8, pending;
        385 pkt_data_bad_access_1_1 => 8, r3 < r1, load64 -4, breaks;
        427 corner_case_1_good_access_4 => 9, r3 < r1, load64 -9, pending;
        447 corner_case_1_bad_access_4 => 7, r3 < r1, load64 -7, breaks;
        468 data_pkt_end_good_access_2 => 8, r1 >= r3, load32 -5, pending;
        488 corner_case_1_bad_access_5 => 6, r1 >= r3, load64 -6, breaks;
        530 end_corner_case_good_access_3 => 7, r1 >= r3, load64 -7, pending;
        550 corner_case_1_good_access_5 => 8, r1 >= r3, load64 -8, pending;
        613 pkt_data_bad_access_2_3 => 8, r3 >= r1, load64 -8, breaks;
        720 pkt_end_bad_access_2_4 => 8, r1 <= r3, load64 -8, breaks;
        784 end_pkt_data_good_access_2 => 8, r3 <= r1, load32 -5, pending;
        804 corner_case_1_bad_access_8 => 6, r3 <= r1, load64 -6, breaks;
        846 data_corner_case_good_access_4 => 7, r3 <= r1, load64 -7, pending;
        866 corner_case_1_good_access_8 => 8, r3 <= r1, load64 -8, pending;
    }

    taken! {
        153 end_pkt_data_good_access_1 => 8, r3 > r1, load32 -5, pending;
        174 corner_case_1_bad_access_2 => 6, r3 > r1, load64 -6, breaks;
        217 data_corner_case_good_access_1 => 7, r3 > r1, load64 -7, pending;
        238 corner_case_1_good_access_2 => 8, r3 > r1, load64 -8, pending;
        259 data_pkt_end_good_access_1 => 8, r1 < r3, load32 -5, pending;
        280 corner_case_1_bad_access_3 => 6, r1 < r3, load64 -6, breaks;
        323 end_corner_case_good_access_2 => 7, r1 < r3, load64 -7, pending;
        344 corner_case_1_good_access_3 => 8, r1 < r3, load64 -8, pending;
        570 data_corner_case_good_access_3 => 8, r3 >= r1, load64 -8, pending;
        591 pkt_data_bad_access_1_2 => 8, r3 >= r1, load64 -4, breaks;
        634 corner_case_1_good_access_6 => 9, r3 >= r1, load64 -9, pending;
        655 corner_case_1_bad_access_6 => 7, r3 >= r1, load64 -7, breaks;
        677 end_corner_case_good_access_4 => 8, r1 <= r3, load64 -8, pending;
        698 pkt_end_bad_access_1_2 => 8, r1 <= r3, load64 -4, breaks;
        741 corner_case_1_good_access_7 => 9, r1 <= r3, load64 -9, pending;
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
            fn $name(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>, buffer: &[u8], meta: usize) -> u64 {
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
            fn $name(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>, buffer: &[u8], meta: usize) -> u64 {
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
            fn $name(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>, buffer: &[u8], meta: usize) -> u64 {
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
        886 data_corner_case_good_access_5 => 8, r1 > r3, load64 -8, pending;
        906 pkt_data_bad_access_1_3 => 8, r1 > r3, load64 -4, breaks;
        948 corner_case_1_good_access_9 => 9, r1 > r3, load64 -9, pending;
        968 corner_case_1_bad_access_9 => 7, r1 > r3, load64 -7, breaks;
        1032 pkt_meta_bad_access_2_1 => 8, r3 > r1, load64 -8, breaks;
        1138 pkt_data_bad_access_2_6 => 8, r1 < r3, load64 -8, breaks;
        1201 meta_corner_case_good_access_2 => 8, r3 < r1, load64 -8, pending;
        1221 pkt_meta_bad_access_1_1 => 8, r3 < r1, load64 -4, breaks;
        1263 corner_case_1_good_access_12 => 9, r3 < r1, load64 -9, pending;
        1283 corner_case_1_bad_access_12 => 7, r3 < r1, load64 -7, breaks;
        1304 meta_pkt_data_good_access_2 => 8, r1 >= r3, load32 -5, pending;
        1324 corner_case_1_bad_access_13 => 6, r1 >= r3, load64 -6, breaks;
        1366 data_corner_case_good_access_7 => 7, r1 >= r3, load64 -7, pending;
        1386 corner_case_1_good_access_13 => 8, r1 >= r3, load64 -8, pending;
        1449 pkt_meta_bad_access_2_3 => 8, r3 >= r1, load64 -8, breaks;
        1556 pkt_data_bad_access_2_8 => 8, r1 <= r3, load64 -8, breaks;
        1620 data_pkt_meta_good_access_2 => 8, r3 <= r1, load32 -5, pending;
        1640 corner_case_1_bad_access_16 => 6, r3 <= r1, load64 -6, breaks;
        1682 meta_corner_case_good_access_4 => 7, r3 <= r1, load64 -7, pending;
        1702 corner_case_1_good_access_16 => 8, r3 <= r1, load64 -8, pending;
    }

    taken! {
        989 data_pkt_meta_good_access_1 => 8, r3 > r1, load32 -5, pending;
        1010 corner_case_1_bad_access_10 => 6, r3 > r1, load64 -6, breaks;
        1053 meta_corner_case_good_access_1 => 7, r3 > r1, load64 -7, pending;
        1074 corner_case_1_good_access_10 => 8, r3 > r1, load64 -8, pending;
        1095 meta_pkt_data_good_access_1 => 8, r1 < r3, load32 -5, pending;
        1116 corner_case_1_bad_access_11 => 6, r1 < r3, load64 -6, breaks;
        1159 data_corner_case_good_access_6 => 7, r1 < r3, load64 -7, pending;
        1180 corner_case_1_good_access_11 => 8, r1 < r3, load64 -8, pending;
        1406 meta_corner_case_good_access_3 => 8, r3 >= r1, load64 -8, pending;
        1427 pkt_meta_bad_access_1_2 => 8, r3 >= r1, load64 -4, breaks;
        1470 corner_case_1_good_access_14 => 9, r3 >= r1, load64 -9, pending;
        1491 corner_case_1_bad_access_14 => 7, r3 >= r1, load64 -7, breaks;
        1513 data_corner_case_good_access_8 => 8, r1 <= r3, load64 -8, pending;
        1534 pkt_data_bad_access_1_4 => 8, r1 <= r3, load64 -4, breaks;
        1577 corner_case_1_good_access_15 => 9, r1 <= r3, load64 -9, pending;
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
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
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
    fn meta_access_test1(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &[u8],
        meta: usize,
    ) -> u64 {
        let r2 = buffer.as_ptr();
        let r3 = r2.wrapping_add(meta.min(buffer.len()));
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test2(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &[u8],
        meta: usize,
    ) -> u64 {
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
    fn meta_access_test3(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &[u8],
    ) -> u64 {
        let r2 = buffer.as_ptr();
        let r3 = buffer.as_ptr_range().end;
        let r0 = r2.wrapping_add(8);
        if r0 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test4(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &[u8],
        meta: usize,
    ) -> u64 {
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
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &[u8],
        meta: usize,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r3 = buffer.as_ptr();
        let r4 = r3.wrapping_add(meta.min(buffer.len()));
        let r0 = r3.wrapping_add(8);
        if r0 <= r4 {
            let r2: u64 = (-8_i64).cast_unsigned();
            bpf_xdp_adjust_meta(
                context,
                i64::from(low32(r2).cast_signed()).cast_unsigned(),
            );
            let _r0 = ended();
        }
        0
    }

    #[inline(never)]
    fn meta_access_test6(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &[u8],
        meta: usize,
    ) -> u64 {
        let r2 = buffer.as_ptr();
        let r3 = r2.wrapping_add(meta.min(buffer.len()));
        let r0 = r3.wrapping_add(8);
        let r4 = r2.wrapping_add(8);
        if r4 <= r0 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    pending!(meta_access_test1 => [LinuxSafe, XDP]);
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
    fn meta_access_test7(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &[u8],
        meta: usize,
    ) -> u64 {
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
    fn meta_access_test8(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &[u8],
        meta: usize,
    ) -> u64 {
        let r2 = buffer.as_ptr();
        let r3 = r2.wrapping_add(meta.min(buffer.len()));
        let r4 = r2.wrapping_add(0xFFFF);
        if r4 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn meta_access_test9(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &[u8],
        meta: usize,
    ) -> u64 {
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
    fn meta_access_test10(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &[u8],
        meta: usize,
    ) -> u64 {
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
    fn meta_access_test11(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &[u8],
        meta: usize,
    ) -> u64 {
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
    fn meta_access_test12(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &[u8],
        meta: usize,
    ) -> u64 {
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
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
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

    pending!(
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
    fn xdp_using_ifindex_from_netdev(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let mut r0: u64 = 0;
        let r2 = load32(ptr::from_ref(context).cast::<u8>(), 12);
        if r2 >= 1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn xdp_store_bytes_from_ro_map(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r6;
        let r2: u64 = 0;
        let r4: u64 = 8;
        bpf_xdp_store_bytes(
            r1,
            u64::from(low32(r2)),
            r0.as_ptr(),
            u64::from(low32(r4)),
        )
        .cast_signed()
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
///
/// The unprivileged loader with `CAP_BPF` and `CAP_NET_ADMIN` reads as
/// `tc_uninit_mtu_unprivileged`: the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn tc_uninit_mtu(
        ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let mut mtu = MaybeUninit::<u32>::uninit();
        bpf_check_mtu(ctx, 0, mtu.as_mut_ptr(), 0, 0);
        0
    }

    #[inline(never)]
    fn tc_uninit_mtu_unprivileged(
        ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
    ) -> u64 {
        unprivileged();
        capable(CAP_BPF);
        capable(CAP_NET_ADMIN);
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let mut mtu = MaybeUninit::<u32>::uninit();
        bpf_check_mtu(ctx, 0, mtu.as_mut_ptr(), 0, 0);
        0
    }

    holds!(tc_uninit_mtu => [LinuxSafe, XDP]);
    breaks!(tc_uninit_mtu_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/verifier_ld_ind.c:9` to `:104`, "ld_ind: check calling conv, r1"
/// to "... r5" and "... r7": a `socket` program writes 1 into `r1` to `r5`
/// or `r7`, loads 4 bytes at that register plus `-0x200000` (`LD_IND`) and
/// returns the register. `__failure __msg("R1 !read_ok")` to `__msg("R5
/// !read_ok")`, each with `__failure_unpriv`, and `__success __success_unpriv
/// __retval(1)` for `r7`: the kernel ends the load of the first five
/// programs, the load leaving `r1` to `r5` unwritten, and loads the sixth.
///
/// The unprivileged loader reads as `ind_check_calling_conv_r1_unprivileged`,
/// `ind_check_calling_conv_r2_unprivileged`,
/// `ind_check_calling_conv_r3_unprivileged`,
/// `ind_check_calling_conv_r4_unprivileged`,
/// `ind_check_calling_conv_r5_unprivileged` and
/// `ind_check_calling_conv_r7_unprivileged`: the kernel loads
/// `ind_check_calling_conv_r7` and ends `ind_check_calling_conv_r1`,
/// `ind_check_calling_conv_r2`, `ind_check_calling_conv_r3`,
/// `ind_check_calling_conv_r4` and `ind_check_calling_conv_r5` for it.
const _: () = {
    #[inline(never)]
    fn ind_check_calling_conv_r1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let r1: u64 = 1;
        let off = low32(r1).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        unprivileged();
        let r1: u64 = 1;
        let off = low32(r1).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let r2: u64 = 1;
        let off = low32(r2).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        unprivileged();
        let r2: u64 = 1;
        let off = low32(r2).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let r3: u64 = 1;
        let off = low32(r3).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r3_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        unprivileged();
        let r3: u64 = 1;
        let off = low32(r3).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let r4: u64 = 1;
        let off = low32(r4).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r4_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        unprivileged();
        let r4: u64 = 1;
        let off = low32(r4).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r5(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let r5: u64 = 1;
        let off = low32(r5).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r5_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        unprivileged();
        let r5: u64 = 1;
        let off = low32(r5).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ind_check_calling_conv_r7(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let r7: u64 = 1;
        let off = low32(r7).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        r7
    }

    #[inline(never)]
    fn ind_check_calling_conv_r7_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        unprivileged();
        let r7: u64 = 1;
        let off = low32(r7).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        r7
    }

    pending!(
        ind_check_calling_conv_r7,
        ind_check_calling_conv_r7_unprivileged,
        => [LinuxSafe, XDP]
    );
    breaks!(
        ind_check_calling_conv_r1,
        ind_check_calling_conv_r1_unprivileged,
        ind_check_calling_conv_r2,
        ind_check_calling_conv_r2_unprivileged,
        ind_check_calling_conv_r3,
        ind_check_calling_conv_r3_unprivileged,
        ind_check_calling_conv_r4,
        ind_check_calling_conv_r4_unprivileged,
        ind_check_calling_conv_r5,
        ind_check_calling_conv_r5_unprivileged,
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
    fn ld_abs_subprog_early_exit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let r0 = ldabs_subprog(packet);
        if r0 == 0 {
            let _r0 = ended();
        }
        0
    }

    #[inline(never)]
    fn ld_ind_subprog_early_exit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let r0 = ldind_subprog(packet);
        if r0 == 0 {
            let _r0 = ended();
        }
        0
    }

    #[inline(never)]
    fn ld_abs_subprog_both_paths_safe(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let _r0 = ldabs_subprog(packet);
        0
    }

    #[inline(never)]
    fn ld_ind_subprog_both_paths_safe(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let _r0 = ldind_subprog(packet);
        0
    }

    pending!(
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
    fn ld_abs_callback_reject(
        skb: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn ld_ind_callback_subprog_reject(
        skb: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut skb = skb;
        bpf_loop(1, ld_ind_callback, ptr::from_mut(&mut skb).cast(), 0);
        0
    }

    #[inline(never)]
    fn ld_ind_global_static(
        skb: *const SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r7: u64 = 0;
        let _r0 = ended();
        load32(skb.cast(), 8)
    }

    #[inline(never)]
    fn ld_ind_global(skb: *const SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        global();
        ld_ind_global_static(skb)
    }

    #[inline(never)]
    extern "C" fn ld_ind_global_callback(_index: u64, ctx: *mut u8) -> i64 {
        // SAFETY: `ctx` addresses the frame slot of the context pointer the
        // main program hands to `bpf_loop`.
        let skb = unsafe {
            ctx.cast::<*const SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>>()
                .read()
        };
        ld_ind_global(skb);
        0
    }

    #[inline(never)]
    fn ld_ind_global_callback_reject(
        skb: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut skb = ptr::from_ref(skb);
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
    fn ld_ind_global_static(
        skb: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let r7: u64 = 0;
        let off = low32(r7).cast_signed().wrapping_add(0);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        load32(ptr::from_ref(skb).cast::<u8>(), 8)
    }

    #[inline(never)]
    fn ld_ind_global(
        skb: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        global();
        ld_ind_global_static(skb, packet)
    }

    #[inline(never)]
    fn ld_ind_global_subprog_ok(
        skb: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        ld_ind_global(skb, packet)
    }

    pending!(ld_ind_global_subprog_ok => [LinuxSafe, XDP]);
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
    fn ld_abs_void_subprog_reject(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0 = ldabs_void_subprog();
        0
    }

    #[inline(never)]
    fn ld_ind_void_subprog_reject(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn ld_abs_check_calling_conv_r1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let _r1: u64 = 0;
        let Some(_r0) = legacy_load::<4>(packet, -0x200000) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ld_abs_check_calling_conv_r2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let _r2: u64 = 0;
        let Some(_r0) = legacy_load::<4>(packet, -0x200000) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ld_abs_check_calling_conv_r3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let _r3: u64 = 0;
        let Some(_r0) = legacy_load::<4>(packet, -0x200000) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ld_abs_check_calling_conv_r4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let _r4: u64 = 0;
        let Some(_r0) = legacy_load::<4>(packet, -0x200000) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ld_abs_check_calling_conv_r5(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let _r5: u64 = 0;
        let Some(_r0) = legacy_load::<4>(packet, -0x200000) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn ld_abs_check_calling_conv_r7(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let r7: u64 = 0;
        let Some(_r0) = legacy_load::<4>(packet, -0x200000) else {
            return 0;
        };
        r7
    }

    pending!(ld_abs_check_calling_conv_r7 => [LinuxSafe, XDP]);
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
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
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
        bpf_skb_vlan_push(r1, u64::from(low16(r2)), u64::from(low16(r3)));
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
    fn ld_abs_invalid_op_1(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn ld_abs_invalid_op_2(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let _r0: u64 = 256;
        ended()
    }

    #[inline(never)]
    fn ld_abs_vlan_abs_test_2(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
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
        bpf_skb_vlan_push(r1, u64::from(low16(r2)), u64::from(low16(r3)));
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

    pending!(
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
    fn ld_abs_nmap_reduced(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn ld_abs_div_abs_test_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn ld_abs_div_abs_test_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn ld_abs_div_abs_test_3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r7: u64 = 0;
        let Some(r0) = legacy_load::<1>(packet, 3) else {
            return 0;
        };
        u64::from(div32(low32(r0), low32(r7)))
    }

    #[inline(never)]
    fn ld_abs_div_abs_test_4(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r7: u64 = 0;
        let Some(r0) = legacy_load::<1>(packet, 256) else {
            return 0;
        };
        u64::from(div32(low32(r0), low32(r7)))
    }

    pending!(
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
    fn ld_abs_vlan_abs_test_1(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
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
                let r0 = bpf_skb_vlan_push(r1, u64::from(low16(r2)), u64::from(low16(r3))).cast_signed();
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
                let r0 = bpf_skb_vlan_pop(r1).cast_signed();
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
    #[allow(unused_assignments)]
    fn ld_abs_jump_around_ld_abs(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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

    pending!(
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
    static MAP_HASH_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1, 0);

    #[inline(never)]
    fn test1_valid_packet_ptr_range(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r1 = r2.wrapping_add(8);
        if r1 <= r3 {
            let r1 = map_hash_8b;
            let r3 = r2;
            let r4: u64 = 0;
            bpf_map_update_elem(r1.cast(), r2, r3, r4);
        }
        0
    }

    #[inline(never)]
    fn packet_test2_unchecked_packet_ptr(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let r2 = packet.as_ptr();
        let r1 = map_hash_8b;
        bpf_map_lookup_elem(r1.cast(), r2);
        0
    }

    #[inline(never)]
    fn to_packet_test3_variable_add(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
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
            bpf_map_lookup_elem(r1.cast(), r2);
        }
        0
    }

    #[inline(never)]
    fn packet_ptr_with_bad_range_1(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r4 = r2.wrapping_add(4);
        if r4 <= r3 {
            return 0;
        }
        let r1 = map_hash_8b;
        bpf_map_lookup_elem(r1.cast(), r2);
        0
    }

    #[inline(never)]
    fn ptr_with_too_short_range_1(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let packet = packet.as_ptr_range();
        let mut r2 = packet.start;
        let r3 = packet.end;
        r2 = r2.wrapping_add(1);
        let r4 = r2.wrapping_add(7);
        if r4 <= r3 {
            let r1 = map_hash_8b;
            bpf_map_lookup_elem(r1.cast(), r2);
        }
        0
    }

    #[inline(never)]
    fn cls_valid_packet_ptr_range(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r1 = r2.wrapping_add(8);
        if r1 <= r3 {
            let r1 = map_hash_8b;
            let r3 = r2;
            let r4: u64 = 0;
            bpf_map_update_elem(r1.cast(), r2, r3, r4);
        }
        0
    }

    #[inline(never)]
    fn test7_cls_unchecked_packet_ptr(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let r2 = packet.as_ptr();
        let r1 = map_hash_8b;
        bpf_map_lookup_elem(r1.cast(), r2);
        0
    }

    #[inline(never)]
    fn packet_test8_cls_variable_add(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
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
            bpf_map_lookup_elem(r1.cast(), r2);
        }
        0
    }

    #[inline(never)]
    fn packet_ptr_with_bad_range_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let packet = packet.as_ptr_range();
        let r2 = packet.start;
        let r3 = packet.end;
        let r4 = r2.wrapping_add(4);
        if r4 <= r3 {
            return 0;
        }
        let r1 = map_hash_8b;
        bpf_map_lookup_elem(r1.cast(), r2);
        0
    }

    #[inline(never)]
    fn ptr_with_too_short_range_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let packet = packet.as_ptr_range();
        let mut r2 = packet.start;
        let r3 = packet.end;
        r2 = r2.wrapping_add(1);
        let r4 = r2.wrapping_add(7);
        if r4 <= r3 {
            let r1 = map_hash_8b;
            bpf_map_lookup_elem(r1.cast(), r2);
        }
        0
    }

    pending!(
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
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let packet = packet.as_ptr_range();
        let mut r6 = packet.start;
        let r7 = packet.end;
        r6 = r6.wrapping_add(1);
        let r3 = r6.wrapping_add(7);
        if r3 <= r7 {
            let r2: u64 = 0;
            let r4: u64 = 42;
            let r5: u64 = 0;
            bpf_skb_store_bytes(
                context,
                u64::from(low32(r2)),
                r3,
                u64::from(low32(r4)),
                r5,
            );
        }
        0
    }

    #[inline(never)]
    fn test12_cls_unsuitable_helper_2(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let packet = packet.as_mut_ptr_range();
        let mut r6 = packet.start;
        let r7 = packet.end;
        let r3 = r6;
        r6 = r6.wrapping_add(8);
        if r6 <= r7 {
            let r2: u64 = 0;
            let r4: u64 = 4;
            bpf_skb_load_bytes(
                context,
                u64::from(low32(r2)),
                r3,
                u64::from(low32(r4)),
            );
        }
        0
    }

    #[inline(never)]
    fn packet_test13_cls_helper_ok(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn test14_cls_helper_ok_sub(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn test15_cls_helper_fail_sub(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn cls_helper_fail_range_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn cls_helper_fail_range_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn cls_helper_fail_range_3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn test19_cls_helper_range_zero(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn test20_pkt_end_as_input(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
    fn to_packet_test21_wrong_reg(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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
            u64::from(low32(r2)),
            ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        );
        0
    }

    pending!(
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

/// `progs/skb_pkt_end.c:32`, `main_prog`: the `tc` program takes the IPv4
/// header through the `__always_inline` function `get_iphdr`, which answers
/// null where `data + ETH_IPV4_TCP_SIZE` (14 + 20 + 20) passes `data_end`
/// and `data + 14` otherwise; it returns -1 at a null header, at a
/// `protocol` (9) other than `IPPROTO_TCP` (6) and at a TCP `dest` (2 past
/// the 20-byte header) other than 0, then reads `urg_ptr` (18), adds 1 to
/// the frame byte `proto` and hands it to `bpf_skb_store_bytes(skb, 14 + 9,
/// &proto, 1, BPF_F_RECOMPUTE_CSUM)` (`BPF_F_RECOMPUTE_CSUM` 1), returning
/// `urg_ptr`. `prog_tests/test_skb_pkt_end.c` states that
/// `skb_pkt_end__open_and_load()` answers a skeleton: the kernel loads the
/// program.
const _: () = {
    #[inline(always)]
    fn get_iphdr(data: *const u8, data_end: *const u8) -> *const u8 {
        if data.wrapping_add(14 + 20 + 20) > data_end {
            return ptr::null();
        }
        data.wrapping_add(14)
    }

    #[inline(never)]
    fn main_prog(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let packet = packet.as_ptr_range();
        let ip = get_iphdr(packet.start, packet.end);
        if ip.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let mut proto = low8(load8(ip, 9));
        if proto != 6 {
            return i64::from(-1_i32).cast_unsigned();
        }
        let tcp = ip.wrapping_add(20);
        if load16(tcp, 2) != 0 {
            return i64::from(-1_i32).cast_unsigned();
        }
        if tcp.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let urg_ptr = i32::from(low16(load16(tcp, 18)));
        proto = proto.wrapping_add(1);
        bpf_skb_store_bytes(
            context,
            u64::from(14_u32 + 9),
            ptr::from_ref(&proto),
            1,
            1,
        );
        i64::from(urg_ptr).cast_unsigned()
    }

    pending!(main_prog => [LinuxSafe, XDP]);
};

/// `progs/test_xdp_adjust_tail_grow.c:6`, `_xdp_adjust_tail_grow`: the
/// `xdp` program takes the `int` `data_len` of `bpf_xdp_get_buff_len(xdp)`,
/// picks `offset` 4096 for 54, 65536 for 53, 40 for 74, 128 for 64, `4096 -
/// 256 - tailroom - data_len` for 128 (`tailroom` 320 on x86-64), 10 for
/// 9000, 4096 for 9001, 10 for 90000 and 65536 for 90001, returning
/// `XDP_ABORTED` (0) for any other length, and returns `XDP_DROP` (1) where
/// `bpf_xdp_adjust_tail(xdp, offset)` answers nonzero and `XDP_TX` (3)
/// otherwise. `prog_tests/xdp_adjust_tail.c` states `ASSERT_OK(err,
/// "test_xdp_adjust_tail_grow")` on `bpf_prog_test_load`: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    fn _xdp_adjust_tail_grow(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let data_len = low32(bpf_xdp_get_buff_len(context)).cast_signed();
        let tailroom: i32 = 320;
        let offset: i32 = match data_len {
            54 => 4096,
            53 => 65536,
            74 => 40,
            64 => 128,
            128 => 4096 - 256 - tailroom - data_len,
            9000 => 10,
            9001 => 4096,
            90000 => 10,
            90001 => 65536,
            _ => return 0,
        };
        if bpf_xdp_adjust_tail(context, i64::from(offset).cast_unsigned())
            .cast_signed()
            != 0
        {
            return 1;
        }
        3
    }

    pending!(_xdp_adjust_tail_grow => [LinuxSafe, XDP]);
};

/// `progs/test_xdp_adjust_tail_shrink.c:12`, `_xdp_adjust_tail_shrink`: the
/// `xdp` program picks `offset` 256 where `bpf_xdp_get_buff_len(xdp)`
/// answers 54; for 9000 it returns `XDP_DROP` (1) where `data + 1` passes
/// `data_end` and picks 10, 4100 or 8200 for the first packet byte 0, 1 or
/// 2, returning `XDP_DROP` for any other byte; for any other length it picks
/// 20. It returns `XDP_DROP` where `bpf_xdp_adjust_tail(xdp, 0 - offset)`
/// answers nonzero and `XDP_TX` (3) otherwise.
/// `prog_tests/xdp_adjust_tail.c` states `ASSERT_OK(err,
/// "test_xdp_adjust_tail_shrink")` on `bpf_prog_test_load`: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    fn _xdp_adjust_tail_shrink(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let packet = packet.as_ptr_range();
        let data_end = packet.end;
        let data = packet.start;
        let offset: i32 = match bpf_xdp_get_buff_len(context) {
            54 => 256,
            9000 => {
                if data.wrapping_add(1) > data_end {
                    return 1;
                }
                match load8(data, 0) {
                    0 => 10,
                    1 => 4100,
                    2 => 8200,
                    _ => return 1,
                }
            }
            _ => 20,
        };
        if bpf_xdp_adjust_tail(
            context,
            i64::from(0_i32.wrapping_sub(offset)).cast_unsigned(),
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        3
    }

    pending!(_xdp_adjust_tail_shrink => [LinuxSafe, XDP]);
};

/// `progs/test_xdp_context_test_run.c:7`, `xdp_context`: the `xdp` program
/// returns `XDP_ABORTED` (0) where `data_meta + 4` passes `data`, reads the
/// 4-byte `ret` at `data_meta`, returns `XDP_ABORTED` where
/// `bpf_xdp_adjust_meta(xdp, 4)` answers nonzero, and returns `ret`.
/// `prog_tests/xdp_context_test_run.c` states `ASSERT_OK_PTR(skel, "skel")`
/// on `test_xdp_context_test_run__open_and_load()`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn xdp_context(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &[u8],
        meta: usize,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let metadata = buffer.as_ptr();
        let data = metadata.wrapping_add(meta.min(buffer.len()));
        if metadata.wrapping_add(4) > data {
            return 0;
        }
        let ret = load32(metadata, 0);
        if bpf_xdp_adjust_meta(context, 4).cast_signed() != 0 {
            return 0;
        }
        ret
    }

    pending!(xdp_context => [LinuxSafe, XDP]);
};

/// `progs/test_xdp_update_frags.c:12`, `xdp_adjust_frags`: the `xdp.frags`
/// program returns `XDP_DROP` (1) where `data + 4` passes `data_end`, reads
/// the 4-byte `offset` at `data`, copies 16 packet bytes at `offset` into
/// the zeroed frame `val` through `bpf_xdp_load_bytes`, returns `XDP_DROP`
/// at a negative answer or where `val[0]` or `val[15]` differs from `0xaa`,
/// writes `0xbb` into both and writes `val` back through
/// `bpf_xdp_store_bytes`, returning `XDP_DROP` at a negative answer and
/// `XDP_PASS` (2) otherwise. `prog_tests/xdp_adjust_frags.c` returns at a
/// failed `bpf_object__load(obj)` and states `ASSERT_OK(err,
/// "xdp_update_frag")` on the runs past it: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn xdp_adjust_frags(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let packet = packet.as_ptr_range();
        let data_end = packet.end;
        let data = packet.start;
        let mut val = [0_u8; 16];
        if data.wrapping_add(4) > data_end {
            return 1;
        }
        let offset = low32(load32(data, 0));
        let err = bpf_xdp_load_bytes(
            context,
            u64::from(offset),
            val.as_mut_ptr(),
            16,
        )
        .cast_signed();
        if low32(err.cast_unsigned()).cast_signed() < 0 {
            return 1;
        }
        if val[0] != 0xaa || val[15] != 0xaa {
            return 1;
        }
        val[0] = 0xbb;
        val[15] = 0xbb;
        let err =
            bpf_xdp_store_bytes(context, u64::from(offset), val.as_ptr(), 16)
                .cast_signed();
        if low32(err.cast_unsigned()).cast_signed() < 0 {
            return 1;
        }
        2
    }

    pending!(xdp_adjust_frags => [LinuxSafe, XDP]);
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
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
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

    #[inline(never)]
    fn xdp_pull_data_prog(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        pulled: &[u8],
        data_len: &i32,
        pull_len: &i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let packet = packet.as_ptr_range();
        if i64::from(*data_len)
            != address(packet.end)
                .wrapping_sub(address(packet.start))
                .cast_signed()
        {
            return 1;
        }
        if low32(bpf_xdp_pull_data(
            context,
            u64::from(pull_len.cast_unsigned()),
        ))
        .cast_signed()
            != 0
        {
            return 1;
        }
        let pulled = pulled.as_ptr_range();
        let val_p = pulled.start.wrapping_add(1024);
        if val_p.wrapping_add(1) > pulled.end {
            return 1;
        }
        if load8(val_p, 0) != 0xbb {
            return 1;
        }
        2
    }

    pending!(xdp_find_sizes, xdp_pull_data_prog => [LinuxSafe, XDP]);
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
    fn xdp_handler(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        0
    }

    #[inline(never)]
    fn tc_handler(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        0
    }

    #[inline(never)]
    fn xdp_dummy_prog(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        2
    }

    #[inline(never)]
    fn __x64_sys_nop(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        2
    }

    holds!(xdp_handler, tc_handler, xdp_dummy_prog, __x64_sys_nop => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/test_xdp_with_devmap_helpers.c:15` to `:46`, `xdp_redir_prog`,
/// `xdp_dummy_prog`, `xdp_dummy_dm` and `xdp_dummy_dm_frags`, and
/// `progs/test_xdp_with_devmap_frags_helpers.c:15` and `:21`, `xdp_dummy_dm`
/// and `xdp_dummy_dm_frags`: `xdp_redir_prog` returns
/// `bpf_redirect_map(&dm_ports, 0, 0)` on the device map `dm_ports`;
/// `xdp_dummy_dm` of the first object, an `xdp/devmap` program, prints the
/// `ingress_ifindex` (12) and `egress_ifindex` (20) of `struct xdp_md` and
/// the length `data_end - data` through `bpf_trace_printk` with the 42
/// bytes of its frame format, the field the `BPF_XDP_DEVMAP` attach type
/// admits; the others return `XDP_PASS` (2) at once.
/// `prog_tests/xdp_devmap_attach.c` states `ASSERT_OK_PTR(skel,
/// "test_xdp_with_devmap_helpers__open_and_load")` on both objects: the
/// kernel loads the six programs.
const _: () = {
    static DM_PORTS: BpfMap = BpfMap::new(BPF_MAP_TYPE_DEVMAP, 4, 8, 4, 0);

    #[inline(never)]
    fn xdp_redir_prog(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let dm_ports = &raw const DM_PORTS;
        bpf_redirect_map(dm_ports, 0, 0)
    }

    #[inline(never)]
    fn xdp_dummy_prog(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        2
    }

    #[inline(never)]
    fn xdp_dummy_dm(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_DEVMAP>,
        packet: &[u8],
    ) -> u64 {
        let fmt = *b"devmap redirect: dev %u -> dev %u len %u\n\0";
        let packet = packet.as_ptr_range();
        let len =
            low32(address(packet.end).wrapping_sub(address(packet.start)));
        let _ingress_ifindex = load32(ptr::from_ref(context).cast::<u8>(), 12);
        let _egress_ifindex = load32(ptr::from_ref(context).cast::<u8>(), 20);
        let _len = len;
        bpf_trace_printk(fmt.as_ptr(), 42);
        2
    }

    #[inline(never)]
    fn xdp_dummy_dm_frags(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_DEVMAP>,
    ) -> u64 {
        2
    }

    holds!(
        xdp_redir_prog,
        xdp_dummy_prog,
        xdp_dummy_dm_frags,
        => [LinuxSafe, XDP]
    );
    pending!(xdp_dummy_dm => [LinuxSafe, XDP]);
};

const _: () = {
    #[inline(never)]
    fn xdp_dummy_dm(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_DEVMAP>,
    ) -> u64 {
        2
    }

    #[inline(never)]
    fn xdp_dummy_dm_frags(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_DEVMAP>,
    ) -> u64 {
        2
    }

    holds!(xdp_dummy_dm, xdp_dummy_dm_frags => [LinuxSafe, XDP]);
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
    static CPU_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_CPUMAP, 4, 8, 4, 0);

    #[inline(never)]
    fn xdp_redir_prog(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let cpu_map = &raw const CPU_MAP;
        bpf_redirect_map(cpu_map, 0, 0)
    }

    #[inline(never)]
    fn xdp_dummy_prog(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        2
    }

    #[inline(never)]
    fn xdp_dummy_cm(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_CPUMAP>,
        redirect_count: &mut u32,
    ) -> u64 {
        if low32(bpf_get_smp_processor_id()) == 0 {
            *redirect_count = redirect_count.wrapping_add(1);
        }
        if load32(ptr::from_ref(context).cast::<u8>(), 12) == 1 {
            return 1;
        }
        2
    }

    #[inline(never)]
    fn xdp_dummy_cm_frags(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_CPUMAP>,
    ) -> u64 {
        2
    }

    holds!(xdp_redir_prog, xdp_dummy_prog, xdp_dummy_cm, xdp_dummy_cm_frags => [
        LinuxSafe, XDP,
    ]);
};

const _: () = {
    #[inline(never)]
    fn xdp_dummy_cm(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_CPUMAP>,
    ) -> u64 {
        2
    }

    #[inline(never)]
    fn xdp_dummy_cm_frags(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_CPUMAP>,
    ) -> u64 {
        2
    }

    holds!(xdp_dummy_cm, xdp_dummy_cm_frags => [LinuxSafe, XDP]);
};

/// `progs/test_xdp_devmap_tailcall.c:7` and `:22`, `xdp_devmap` and
/// `xdp_entry`, in the four loads of `prog_tests/xdp_devmap_attach.c`:
/// `xdp_devmap` returns `ctx->egress_ifindex` (20 of `struct xdp_md`), a
/// field the kernel admits to an XDP program of the expected attach type
/// `BPF_XDP_DEVMAP` alone (`invalid bpf_context access` otherwise), and
/// `xdp_entry` tail-calls the slot 0 of the program array `xdp_map`, which
/// the loader fills with `xdp_devmap`, and returns 0. The loads set the
/// attach types (`xdp_devmap`, `xdp_entry`) to (`BPF_XDP_DEVMAP`,
/// `BPF_XDP_DEVMAP`), (0, 0), (`BPF_XDP_DEVMAP`, 0) and (0,
/// `BPF_XDP_DEVMAP`), and the file states `ASSERT_OK(err,
/// "test_xdp_devmap_tailcall__load")` for the first and `ASSERT_ERR(err,
/// "test_xdp_devmap_tailcall__load")` for the other three. The first load
/// holds both programs; the second and the fourth end at the field load of
/// `xdp_devmap`; the third loads both programs and ends at the program
/// array, which takes programs of one expected attach type alone, before
/// the load completes, a body of [`ended`] alone.
const _: () = {
    static XDP_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn xdp_devmap(context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_DEVMAP>) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 20)
    }

    #[inline(never)]
    fn xdp_entry(context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_DEVMAP>) -> u64 {
        let xdp_map = &raw const XDP_MAP;
        let context = ptr::from_ref(context).cast::<u8>();
        bpf_tail_call(context, xdp_map, 0);
        0
    }

    holds!(xdp_devmap, xdp_entry => [LinuxSafe, XDP]);
};

const _: () = {
    #[inline(never)]
    fn xdp_devmap_tailcall_0_0(_context: &XdpMd<BPF_PROG_TYPE_XDP>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn xdp_devmap_tailcall_devmap_0(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_DEVMAP>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn xdp_devmap_tailcall_0_devmap(
        _context: &XdpMd<BPF_PROG_TYPE_XDP>,
    ) -> u64 {
        ended()
    }

    breaks!(
        xdp_devmap_tailcall_0_0,
        xdp_devmap_tailcall_devmap_0,
        xdp_devmap_tailcall_0_devmap,
        => [LinuxSafe, XDP]
    );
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
    fn entry(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        1
    }

    #[inline(never)]
    fn xdp_tx(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        3
    }

    holds!(entry, xdp_tx => [LinuxSafe, XDP]);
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
    fn qevent_redirect_verdict(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        verdict_calls: &AtomicU64,
    ) -> u64 {
        verdict_calls.fetch_add(1, Relaxed);
        7
    }

    #[inline(never)]
    fn qevent_redirect_helper(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        helper_calls: &AtomicU64,
        redirect_ifindex: &i32,
    ) -> u64 {
        helper_calls.fetch_add(1, Relaxed);
        bpf_redirect(u64::from(redirect_ifindex.cast_unsigned()), 0)
    }

    holds!(qevent_redirect_verdict, qevent_redirect_helper => [LinuxSafe, XDP]);
};

/// `progs/xdp_metadata2.c:12`, `freplace_rx`: the program that replaces the
/// `xdp` program `rx` of `progs/xdp_metadata.c` zeroes the 4-byte locals
/// `type` and `hash`, calls `bpf_xdp_metadata_rx_hash(ctx, &hash, &type)`,
/// adds 1 to the `.bss` global `called` and returns `XDP_PASS` (2).
/// `prog_tests/xdp_metadata.c` states `ASSERT_OK(xdp_metadata2__load(bpf_obj2),
/// "load freplace skeleton")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn freplace_rx(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        called: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut ty = 0_u32;
        let mut hash = 0_u32;
        bpf_xdp_metadata_rx_hash(context, &raw mut hash, &raw mut ty);
        *called = called.wrapping_add(1);
        2
    }

    pending!(freplace_rx => [LinuxSafe, XDP]);
};

/// `progs/tc_bpf2bpf.c:7` and `:21`, the global `__noinline` `subprog_tc`
/// and `entry_tc`: the `tc` program returns `subprog_tc(skb)`, which keeps
/// `skb` and `ret = 1` live (`__sink`), calls `bpf_skb_change_proto(skb, 0,
/// 0)` and returns `ret`. `prog_tests/tailcalls.c` states
/// `ASSERT_OK_PTR(tc_skel, "tc_bpf2bpf__open_and_load")`: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    fn subprog_tc(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        let skb = skb.cast::<u8>();
        let ret = 1;
        bpf_skb_change_proto(skb, 0, 0);
        ret
    }

    #[inline(never)]
    fn entry_tc(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        i64::from(subprog_tc(context.cast())).cast_unsigned()
    }

    pending!(entry_tc => [LinuxSafe, XDP]);
};

/// `progs/test_lwt_reroute.c:13`, `test_lwt_reroute`: the `lwt_xmit`
/// program returns `BPF_OK` (0) where `skb->mark` (8) holds nonzero and
/// `BPF_DROP` (2) where the 20-byte `struct iphdr` passes `data_end`,
/// stores `bpf_ntohl(iph->daddr) & 0xff` (`daddr` 16) into `mark`, and
/// returns `BPF_OK` where it stores 0 and `BPF_LWT_REROUTE` (128)
/// otherwise. `prog_tests/lwt_reroute.c` fails the run where `ip route add
/// ... encap bpf xmit obj test_lwt_reroute.bpf.o sec lwt_xmit` fails: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn test_lwt_reroute(
        context: &mut SkBuff<BPF_PROG_TYPE_LWT_XMIT>,
        packet: &[u8],
    ) -> u64 {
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

    pending!(test_lwt_reroute => [LinuxSafe, XDP]);
};

/// `progs/xfrm_info.c:21` and `:28`, `set_xfrm_info` and `get_xfrm_info`,
/// over the `.bss` globals `req_if_id` and `resp_if_id` and the 8-byte
/// `struct bpf_xfrm_info___local` (`if_id` 0, `link` 4): the first `tc`
/// program hands `bpf_skb_set_xfrm_info` the local `{ .if_id = req_if_id }`
/// and returns `TC_ACT_SHOT` (2) where it answers nonzero and
/// `TC_ACT_UNSPEC` (-1) otherwise; the second hands
/// `bpf_skb_get_xfrm_info` the zeroed local, returns `TC_ACT_SHOT` for a
/// negative answer, and stores `info.if_id` into `resp_if_id`, returning
/// `TC_ACT_UNSPEC`. `prog_tests/xfrm_info.c` states `ASSERT_OK_PTR(skel,
/// "xfrm_info__open_and_load")`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn set_xfrm_info(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        req_if_id: &u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut info = [0_u8; 8];
        store32(info.as_mut_ptr(), 0, u64::from(*req_if_id));
        if low32(bpf_skb_set_xfrm_info(context, info.as_ptr())).cast_signed()
            != 0
        {
            2
        } else {
            i64::from(-1_i32).cast_unsigned()
        }
    }

    #[inline(never)]
    fn get_xfrm_info(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        resp_if_id: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let mut info = [0_u8; 8];
        if low32(bpf_skb_get_xfrm_info(context, info.as_mut_ptr()))
            .cast_signed()
            < 0
        {
            return 2;
        }
        *resp_if_id = low32(load32(info.as_ptr(), 0));
        i64::from(-1_i32).cast_unsigned()
    }

    pending!(set_xfrm_info, get_xfrm_info => [LinuxSafe, XDP]);
};

/// `progs/test_xdp_attach_fail.c:37`, `tp__xdp__bpf_xdp_link_attach_failed`:
/// the `tp/xdp/bpf_xdp_link_attach_failed` program takes `msg` at
/// `(void *)ctx + (__u16)ctx->msg` (the `__data_loc` field at 8 of the
/// 16-byte context), copies at most `ERRMSG_LEN` (64) bytes of it into the
/// zeroed local `struct xdp_errmsg` through `bpf_probe_read_kernel_str`,
/// outputs the 64 bytes to the perf event array `xdp_errmsg_pb`
/// (`BPF_F_CURRENT_CPU`) and returns 0. `prog_tests/xdp_attach.c` states
/// `ASSERT_OK_PTR(skel, "test_xdp_attach_fail__open_and_load")`: the kernel
/// loads the program.
const _: () = {
    static XDP_ERRMSG_PB: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 0, 0);

    #[inline(never)]
    #[allow(non_snake_case)]
    fn tp__xdp__bpf_xdp_link_attach_failed(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        let xdp_errmsg_pb = &raw const XDP_ERRMSG_PB;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let msg = ctx.wrapping_add(offset(load32(ctx, 8) & 0xffff));
        let mut errmsg = [0_u8; 64];
        bpf_probe_read_kernel_str(errmsg.as_mut_ptr(), 64, msg);
        bpf_perf_event_output(
            ctx,
            xdp_errmsg_pb,
            0xffffffff,
            errmsg.as_ptr(),
            64,
        );
        0
    }

    holds!(tp__xdp__bpf_xdp_link_attach_failed => [LinuxSafe, XDP]);
};

/// `progs/test_dst_clear.c:16` and `progs/decap_sanity.c:28`, `dst_clear`
/// and `decap_sanity`, over the `.bss` flags `had_dst`, `dst_cleared`,
/// `init_csum_partial`, `final_csum_none` and `broken_csum_start`: each
/// `tc` program returns early (`TC_ACT_OK` 0 for `dst_clear`, `TC_ACT_SHOT`
/// 2 for `decap_sanity`) where `skb->protocol` (16) differs from
/// `__bpf_constant_htons(ETH_P_IP)` or `ETH_P_IPV6`, where
/// `bpf_skb_load_bytes` of the IP header at `ETH_HLEN` (14, 20 or 40 bytes)
/// fails, where its protocol differs from `IPPROTO_UDP` (17), where the
/// 8-byte UDP header past it fails to load and where its `dest` differs from
/// `__bpf_constant_htons(UDP_TEST_PORT)` (7777); it takes `kskb =
/// bpf_cast_to_kern_ctx(skb)` and reads `struct sk_buff` at the offsets of
/// the x86-64 kernel BTF: `dst_clear` stores whether `_skb_refdst` (88)
/// holds nonzero into `had_dst`, returns `TC_ACT_SHOT` where
/// `bpf_skb_adjust_room(skb, sizeof(struct iphdr), BPF_ADJ_ROOM_MAC,
/// BPF_F_ADJ_ROOM_FIXED_GSO | BPF_F_ADJ_ROOM_ENCAP_L3_IPV4)` (20, 1, 1 | 2)
/// fails, and stores whether it holds zero into `dst_cleared`;
/// `decap_sanity` compares `ip_summed` (bits 5 and 6 of the byte at 128)
/// with `CHECKSUM_PARTIAL` (3), adjusts the room by `-(ETH_HLEN + 40 + 8)`
/// with mode 1 and `BPF_F_ADJ_ROOM_FIXED_GSO`, compares `ip_summed` with
/// `CHECKSUM_NONE` (0), and sets `broken_csum_start` where `ip_summed`
/// reads `CHECKSUM_PARTIAL` and `csum_start` (140) less the headroom
/// (`data` 208 less `head` 200), unsigned, reaches the head length (`len`
/// 112 less `data_len` 116); both return `TC_ACT_SHOT`.
/// `prog_tests/test_dst_clear.c` and `prog_tests/decap_sanity.c` state
/// `ASSERT_OK_PTR` on their `__open_and_load`: the kernel loads both
/// programs.
const _: () = {
    #[inline(always)]
    fn probe<T>(pointer: *const T, off: usize, size: u32) -> u64 {
        let mut word = 0_u64;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut word).cast(),
            u64::from(size),
            field_of(pointer, off),
        );
        word
    }

    #[inline(never)]
    fn dst_clear(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_EGRESS>,
        had_dst: &mut bool,
        dst_cleared: &mut bool,
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if load32(skb, 16) != u64::from(0x0800_u16.to_be()) {
            return 0;
        }
        let mut iph = [0_u8; 20];
        if bpf_skb_load_bytes(skb, 14, iph.as_mut_ptr(), 20).cast_signed() != 0
        {
            return 0;
        }
        if load8(iph.as_ptr(), 9) != 17 {
            return 0;
        }
        let mut udph = [0_u8; 8];
        if bpf_skb_load_bytes(skb, u64::from(14_u32 + 20), udph.as_mut_ptr(), 8)
            .cast_signed()
            != 0
        {
            return 0;
        }
        if load16(udph.as_ptr(), 2) != u64::from(7777_u16.to_be()) {
            return 0;
        }
        let kskb: *const kernel::SkBuff = bpf_cast_to_kern_ctx(skb).cast();
        *had_dst = probe(kskb, field!(SkBuff, _skb_refdst), 8) != 0;
        if bpf_skb_adjust_room(skb, 20, 1, 1 | 2).cast_signed() != 0 {
            return 2;
        }
        *dst_cleared = probe(kskb, field!(SkBuff, _skb_refdst), 8) == 0;
        2
    }

    #[inline(never)]
    fn decap_sanity(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        init_csum_partial: &mut bool,
        final_csum_none: &mut bool,
        broken_csum_start: &mut bool,
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if load32(skb, 16) != u64::from(0x86DD_u16.to_be()) {
            return 2;
        }
        let mut ip6h = [0_u8; 40];
        if bpf_skb_load_bytes(skb, 14, ip6h.as_mut_ptr(), 40).cast_signed() != 0
        {
            return 2;
        }
        if load8(ip6h.as_ptr(), 6) != 17 {
            return 2;
        }
        let mut udph = [0_u8; 8];
        if bpf_skb_load_bytes(skb, u64::from(14_u32 + 40), udph.as_mut_ptr(), 8)
            .cast_signed()
            != 0
        {
            return 2;
        }
        if load16(udph.as_ptr(), 2) != u64::from(7777_u16.to_be()) {
            return 2;
        }
        let kskb: *const kernel::SkBuff = bpf_cast_to_kern_ctx(skb).cast();
        let ip_summed = |kskb: *const kernel::SkBuff| {
            (probe(kskb, field!(SkBuff, ip_summed), 1) >> 5) & 3
        };
        *init_csum_partial = ip_summed(kskb) == 3;
        if bpf_skb_adjust_room(
            skb,
            i64::from(-(14 + 40 + 8)).cast_unsigned(),
            1,
            1,
        )
        .cast_signed()
            != 0
        {
            return 2;
        }
        *final_csum_none = ip_summed(kskb) == 0;
        let headroom =
            low32(probe(kskb, field!(SkBuff, data), 8).wrapping_sub(probe(
                kskb,
                field!(SkBuff, head),
                8,
            )));
        let start_offset = low32(probe(kskb, field!(SkBuff, csum_start), 2))
            .wrapping_sub(headroom);
        let headlen = low32(probe(kskb, field!(SkBuff, len), 4))
            .wrapping_sub(low32(probe(kskb, field!(SkBuff, data_len), 4)));
        if ip_summed(kskb) == 3 && start_offset >= headlen {
            *broken_csum_start = true;
        }
        2
    }

    pending!(dst_clear, decap_sanity => [LinuxSafe, XDP]);
};

/// `progs/test_xdp_bpf2bpf.c:46` and `:62`, `trace_on_entry` and
/// `trace_on_exit`: the `fentry` and `fexit` programs the loader attaches
/// to the `xdp` program `_xdp_tx_iptunnel` of `test_xdp.bpf.o` read
/// `xdp->rxq->dev->ifindex` through the `struct xdp_buff` argument (`rxq`
/// 32, `dev` 0 of `struct xdp_rxq_info`, `ifindex` 224 of `struct
/// net_device`, the CO-RE offsets of the x86-64 kernel BTF) into the
/// 8-byte local `struct meta` with `bpf_xdp_get_buff_len`, output it to the
/// perf event array `perf_buf_map` with the flags `(__u64)meta.pkt_len <<
/// 32 | BPF_F_CURRENT_CPU`, and store the `ifindex` again into the `.bss`
/// global `test_result_fentry`; the `fexit` program stores its `int ret`
/// into `test_result_fexit`; both return 0. `prog_tests/xdp_bpf2bpf.c`
/// states `ASSERT_OK(err, "test_xdp_bpf2bpf__load")`: the kernel loads both
/// programs.
const _: () = {
    static PERF_BUF_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 0, 0);

    #[inline(always)]
    fn probe<T>(pointer: *const T, off: usize, size: u32) -> u64 {
        let mut word = 0_u64;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut word).cast(),
            u64::from(size),
            field_of(pointer, off),
        );
        word
    }

    #[inline(always)]
    fn ifindex(xdp: *const kernel::XdpBuff) -> i32 {
        let rxq = kernel_pointer::<kernel::XdpRxqInfo>(probe(
            xdp,
            field!(XdpBuff, rxq),
            8,
        ));
        let dev = kernel_pointer::<kernel::NetDevice>(probe(
            rxq,
            field!(XdpRxqInfo, dev),
            8,
        ));
        low32(probe(dev, field!(NetDevice, ifindex), 4)).cast_signed()
    }

    #[inline(never)]
    fn trace_on_entry(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test_result_fentry: &mut u64,
    ) -> u64 {
        let perf_buf_map = &raw const PERF_BUF_MAP;
        let xdp = kernel_pointer::<kernel::XdpBuff>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let mut meta = [0_u8; 8];
        let pointer = meta.as_mut_ptr();
        store32(pointer, 0, u64::from(ifindex(xdp).cast_unsigned()));
        let pkt_len = low32(bpf_xdp_get_buff_len(xdp.cast())).cast_signed();
        store32(pointer, 4, u64::from(pkt_len.cast_unsigned()));
        bpf_xdp_output(
            xdp.cast(),
            perf_buf_map,
            (i64::from(pkt_len).cast_unsigned() << 32) | 0xffffffff,
            meta.as_ptr(),
            8,
        );
        *test_result_fentry = i64::from(ifindex(xdp)).cast_unsigned();
        0
    }

    #[inline(never)]
    fn trace_on_exit(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test_result_fexit: &mut u64,
    ) -> u64 {
        let ret =
            low32(load64(ptr::from_ref(context).cast::<u8>(), 8)).cast_signed();
        *test_result_fexit = i64::from(ret).cast_unsigned();
        0
    }

    holds!(trace_on_exit => [LinuxSafe, XDP]);
    pending!(trace_on_entry => [LinuxSafe, XDP]);
};

/// `progs/test_tc_peer.c:17` to `:82`, `tc_chk`, `tc_dst`, `tc_src`,
/// `tc_dst_ing`, `tc_src_ing`, `tc_dst_l3` and `tc_src_l3`, over the
/// `.rodata` ifindexes `IFINDEX_SRC` and `IFINDEX_DST` the loader writes
/// and the 6-byte `.rodata` arrays `src_mac` and `dst_mac`: `tc_chk` returns
/// `TC_ACT_SHOT` (2); `tc_dst` and `tc_src` return `bpf_redirect_peer` to
/// the other ifindex; `tc_dst_ing` and `tc_src_ing` store 1 into a zero
/// `skb->mark` and return `bpf_redirect_peer(..., BPF_F_EGRESS)` (1), and
/// otherwise `bpf_redirect` to their own side; `tc_dst_l3` returns
/// `bpf_redirect(IFINDEX_SRC, 0)`; `tc_src_l3` keeps `skb->protocol` in a
/// 2-byte local, returns `TC_ACT_SHOT` where `bpf_skb_change_head(skb,
/// ETH_HLEN, 0)` or one of the three `bpf_skb_store_bytes` of `src_mac`,
/// `dst_mac` (`ETH_ALEN` 6 bytes at 0 and 6) and the protocol (2 bytes at
/// 12) fails, and returns `bpf_redirect_peer(IFINDEX_DST, 0)`.
/// `prog_tests/tc_redirect.c` states `ASSERT_OK(err, "test_tc_peer__load")`:
/// the kernel loads the seven programs.
const _: () = {
    #[inline(never)]
    fn tc_chk(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        2
    }

    #[inline(never)]
    fn tc_dst(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        ifindex_src: &u32,
    ) -> u64 {
        bpf_redirect_peer(u64::from(*ifindex_src), 0)
    }

    #[inline(never)]
    fn tc_src(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        ifindex_dst: &u32,
    ) -> u64 {
        bpf_redirect_peer(u64::from(*ifindex_dst), 0)
    }

    #[inline(never)]
    fn tc_dst_ing(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        ifindex_src: &u32,
        ifindex_dst: &u32,
    ) -> u64 {
        let skb = ptr::from_mut(context).cast::<u8>();
        if load32(skb, 8) == 0 {
            store32(skb, 8, 0x1);
            return bpf_redirect_peer(u64::from(*ifindex_src), 1);
        }
        bpf_redirect(u64::from(*ifindex_dst), 0)
    }

    #[inline(never)]
    fn tc_src_ing(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        ifindex_src: &u32,
        ifindex_dst: &u32,
    ) -> u64 {
        let skb = ptr::from_mut(context).cast::<u8>();
        if load32(skb, 8) == 0 {
            store32(skb, 8, 0x1);
            return bpf_redirect_peer(u64::from(*ifindex_dst), 1);
        }
        bpf_redirect(u64::from(*ifindex_src), 0)
    }

    #[inline(never)]
    fn tc_dst_l3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        ifindex_src: &u32,
    ) -> u64 {
        bpf_redirect(u64::from(*ifindex_src), 0)
    }

    #[inline(never)]
    fn tc_src_l3(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        ifindex_dst: &u32,
        src_mac: &[u8; 6],
        dst_mac: &[u8; 6],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let proto = low16(load32(skb, 16));
        if bpf_skb_change_head(skb, 14, 0).cast_signed() != 0 {
            return 2;
        }
        if bpf_skb_store_bytes(skb, 0, src_mac.as_ptr(), 6, 0).cast_signed()
            != 0
        {
            return 2;
        }
        if bpf_skb_store_bytes(skb, 6, dst_mac.as_ptr(), 6, 0).cast_signed()
            != 0
        {
            return 2;
        }
        if bpf_skb_store_bytes(
            skb,
            u64::from(6_u32 + 6),
            (&raw const proto).cast(),
            2,
            0,
        )
        .cast_signed()
            != 0
        {
            return 2;
        }
        bpf_redirect_peer(u64::from(*ifindex_dst), 0)
    }

    holds!(
        tc_chk,
        tc_dst,
        tc_src,
        tc_dst_ing,
        tc_src_ing,
        tc_dst_l3,
        => [LinuxSafe, XDP]
    );
    pending!(tc_src_l3 => [LinuxSafe, XDP]);
};

/// `progs/test_lwt_redirect.c:41` to `:85`, `test_lwt_redirect_in`,
/// `test_lwt_redirect_out`, `test_lwt_redirect_out_nomac` and
/// `test_lwt_redirect_in_nomac`: each `lwt` program returns `BPF_OK` (0)
/// where `get_redirect_target` answers negative (the 20-byte IPv4 header
/// past `data_end`) and otherwise redirects to `bpf_ntohl(iph->daddr) &
/// 0xff`, ingress (`BPF_F_INGRESS` 1) or egress; the first two first run
/// `prepend_dummy_mac`, which grows the head by `ETH_HLEN` (14) through
/// `bpf_skb_change_head` and stores the 14-byte local `mac` at 0, returning
/// `BPF_DROP` (2) where it fails. `prog_tests/lwt_redirect.c` fails the run
/// where `ip route add ... encap bpf ... obj test_lwt_redirect.bpf.o sec
/// <section>` fails: the kernel loads the four programs.
const _: () = {
    #[inline(always)]
    fn prepend_dummy_mac(skb: *const SkBuff<BPF_PROG_TYPE_LWT_XMIT>) -> i32 {
        let skb = skb.cast::<u8>();
        let mac: [u8; 14] = [
            0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0xf, 0xe, 0xd, 0xc, 0xb, 0xa, 0x08,
            0x00,
        ];
        if bpf_skb_change_head(skb, 14, 0).cast_signed() != 0 {
            return -1;
        }
        if bpf_skb_store_bytes(skb, 0, mac.as_ptr(), 14, 0).cast_signed() != 0 {
            return -1;
        }
        0
    }

    #[inline(always)]
    fn get_redirect_target(packet: &[u8]) -> i32 {
        let range = packet.as_ptr_range();
        if range.start.wrapping_add(20) > range.end {
            return -1;
        }
        let iph = range.start;
        (low32(load32(iph, 16)).swap_bytes() & 0xff).cast_signed()
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro redirect($($name:ident: $mac:literal, $flags:literal;)+) {
        $(
            #[inline(never)]
            fn $name(
                context: &SkBuff<BPF_PROG_TYPE_LWT_XMIT>,
                packet: &[u8],
            ) -> u64 {
                let context = ptr::from_ref(context);
                let target = get_redirect_target(packet);
                if target < 0 {
                    return 0;
                }
                if $mac && prepend_dummy_mac(context) != 0 {
                    return 2;
                }
                bpf_redirect(u64::from(target.cast_unsigned()), $flags)
            }
        )+
    }

    redirect! {
        test_lwt_redirect_in: true, 1;
        test_lwt_redirect_out: true, 0;
        test_lwt_redirect_out_nomac: false, 0;
        test_lwt_redirect_in_nomac: false, 1;
    }

    pending!(
        test_lwt_redirect_in,
        test_lwt_redirect_out,
        test_lwt_redirect_out_nomac,
        test_lwt_redirect_in_nomac,
        => [LinuxSafe, XDP]
    );
};

/// `progs/ip_check_defrag.c:85`, `defrag`, over the `.bss` global `volatile
/// int shootdowns`: the `netfilter` program switches on
/// `bpf_ntohs(ctx->skb->protocol)` (180 of `struct sk_buff`), returning
/// `NF_ACCEPT` (1) for a protocol other than `ETH_P_IP` (`0x0800`) and
/// `ETH_P_IPV6` (`0x86DD`); `handle_v4` and `handle_v6` (static) build a
/// dynptr over `ctx->skb` through `bpf_dynptr_from_skb(skb, 0, &ptr)`,
/// returning `NF_DROP` (0) where it fails, take `bpf_dynptr_slice(&ptr, 0,
/// buf, sizeof(buf))` over the zeroed 20-byte `iph_buf` or 40-byte
/// `ip6h_buf`, returning `NF_DROP` for null, and add 1 to `shootdowns` and
/// return `NF_DROP` for a fragment (`is_frag_v4`: `IP_MF` (`0x2000`) of
/// `bpf_ntohs(iph->frag_off)` (6) or a nonzero `IP_OFFSET` (`0x1FFF`) part;
/// `is_frag_v6`: `nexthdr` (6) `NEXTHDR_FRAGMENT` (44)), returning
/// `NF_ACCEPT` otherwise. `prog_tests/ip_check_defrag.c` states
/// `ASSERT_OK_PTR` on `ip_check_defrag__open_and_load()`: the kernel loads
/// the program.
const _: () = {
    #[inline(always)]
    fn is_frag_v4(iph: *const u8) -> bool {
        let mut offset = i32::from(low16(load16(iph, 6)).swap_bytes());
        let flags = offset & !0x1FFF;
        offset &= 0x1FFF;
        offset <<= 3;
        (flags & 0x2000) != 0 || offset != 0
    }

    #[inline(always)]
    fn is_frag_v6(ip6h: *const u8) -> bool {
        load8(ip6h, 6) == 44
    }

    #[inline(always)]
    fn handle_v4(skb: *const kernel::SkBuff, shootdowns: &mut i32) -> u64 {
        let skb = skb.cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut iph_buf = [0_u8; 20];
        if low32(bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast()))
            .cast_signed()
            != 0
        {
            return 0;
        }
        let iph =
            bpf_dynptr_slice(ptr.as_ptr().cast(), 0, iph_buf.as_mut_ptr(), 20);
        if iph.is_null() {
            return 0;
        }
        if is_frag_v4(iph) {
            *shootdowns = shootdowns.wrapping_add(1);
            return 0;
        }
        1
    }

    #[inline(always)]
    fn handle_v6(skb: *const kernel::SkBuff, shootdowns: &mut i32) -> u64 {
        let skb = skb.cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut ip6h_buf = [0_u8; 40];
        if low32(bpf_dynptr_from_skb(skb, 0, ptr.as_mut_ptr().cast()))
            .cast_signed()
            != 0
        {
            return 0;
        }
        let ip6h =
            bpf_dynptr_slice(ptr.as_ptr().cast(), 0, ip6h_buf.as_mut_ptr(), 40);
        if ip6h.is_null() {
            return 0;
        }
        if is_frag_v6(ip6h) {
            *shootdowns = shootdowns.wrapping_add(1);
            return 0;
        }
        1
    }

    #[inline(never)]
    fn defrag(
        ctx: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
        protocol: &u16,
        shootdowns: &mut i32,
    ) -> u64 {
        let skb = kernel_pointer::<kernel::SkBuff>(load64(
            ptr::from_ref(ctx).cast::<u8>(),
            8,
        ));
        let r0 = match protocol.swap_bytes() {
            0x0800 => handle_v4(skb, shootdowns),
            0x86DD => handle_v6(skb, shootdowns),
            _ => 1,
        };
        bounded(r0, 0, 1)
    }

    pending!(defrag => [LinuxSafe, XDP]);
};

/// `progs/test_tc_change_tail.c:57`, `change_tail`, over the `.data` global
/// `long change_tail_ret` (1): the `tc/ingress` program pulls `skb->len`
/// bytes through `bpf_skb_pull_data`, reads the packet the pull leaves
/// (`parse_ip_header`: the 14-byte Ethernet and the 20-byte IPv4 header
/// within `data_end`, `version` 4 and `ihl` of at least 5;
/// `parse_udp_header`: the 8-byte UDP header at `ihl * 4` within `data_end`)
/// and returns `TCX_PASS` (0) where a parse fails, the protocol differs from
/// `IPPROTO_UDP` or the first payload byte passes `data_end`; for the
/// payload byte `'T'` and `'G'` it stores `bpf_skb_change_tail(skb, len -
/// 1, 0)` or `len + 1` into `change_tail_ret` and changes the tail back to
/// `len` where that answers 0, for `'E'` it stores the answer for
/// `BPF_SKB_MAX_LEN` (`PAGE_SIZE << 2`, 16384), for `'Z'` the answer for 0,
/// each returning `TCX_PASS`, and returns `TCX_DROP` (2) for any other byte.
/// `prog_tests/tc_change_tail.c` states `ASSERT_OK_PTR(skel,
/// "test_tc_change_tail__open_and_load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn change_tail(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
        pulled: &[u8],
        change_tail_ret: &mut i64,
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let len = low32(load32(skb, 0)).cast_signed();
        bpf_skb_pull_data(skb, u64::from(len.cast_unsigned()));
        let range = pulled.as_ptr_range();
        let data_end = range.end;
        let data = range.start;
        if data.wrapping_add(14) > data_end {
            return 0;
        }
        let iph = data.wrapping_add(14);
        if data.wrapping_add(14 + 20) > data_end {
            return 0;
        }
        if load8(iph, 0) >> 4 != 4 {
            return 0;
        }
        if load8(iph, 0) & 0xf < 5 {
            return 0;
        }
        if load8(iph, 9) != 17 {
            return 0;
        }
        let udp = iph.wrapping_add(offset((load8(iph, 0) & 0xf) * 4));
        if udp.wrapping_add(8) > data_end {
            return 0;
        }
        let payload = udp.wrapping_add(8);
        if payload.wrapping_add(1) > data_end {
            return 0;
        }
        let byte = load8(payload, 0);
        if byte == u64::from(b'T') || byte == u64::from(b'G') {
            let delta = if byte == u64::from(b'T') { -1 } else { 1 };
            *change_tail_ret = bpf_skb_change_tail(
                skb,
                u64::from(len.wrapping_add(delta).cast_unsigned()),
                0,
            )
            .cast_signed();
            if *change_tail_ret == 0 {
                bpf_skb_change_tail(skb, u64::from(len.cast_unsigned()), 0);
            }
            return 0;
        }
        if byte == u64::from(b'E') {
            *change_tail_ret =
                bpf_skb_change_tail(skb, u64::from(4096_u32 << 2), 0)
                    .cast_signed();
            return 0;
        }
        if byte == u64::from(b'Z') {
            *change_tail_ret = bpf_skb_change_tail(skb, 0, 0).cast_signed();
            return 0;
        }
        2
    }

    pending!(change_tail => [LinuxSafe, XDP]);
};

/// `progs/test_tc_edt.c:96`, `tc_prog`, over the hash map `flow_map` (one
/// `uint64_t` entry) and the `.bss` global `target_rate`: the `tc` program
/// returns `TC_ACT_OK` (0) for a `protocol` other than `ETH_P_IP`;
/// `handle_ipv4` returns `TC_ACT_SHOT` (2) where the Ethernet header, the
/// 20-byte IPv4 header or `ihl * 4` bytes of it pass `data_end` and
/// `TC_ACT_OK` for a protocol other than TCP; `handle_tcp` returns
/// `TC_ACT_SHOT` where the 20-byte TCP header passes `data_end` and
/// `TC_ACT_OK` for a `source` other than `bpf_htons(9000)`, and otherwise
/// `throttle_flow`: `delay_ns = skb->len * NS_PER_SEC / target_rate`
/// (1000000000), `now = bpf_ktime_get_ns()`, `next_tstamp` the stored stamp
/// plus `delay_ns` (0 where the key 0 answers null), `tstamp` the larger of
/// `skb->tstamp` (152) and `now`; where `next_tstamp <= tstamp` it writes
/// `tstamp` (`BPF_ANY`) and returns `TC_ACT_SHOT` where that fails and
/// `TC_ACT_OK` otherwise; it returns `TC_ACT_SHOT` where `next_tstamp - now`
/// reaches `TIME_HORIZON_NS` (`2000 * 1000 * 1000`), calls
/// `bpf_skb_ecn_set_ce` where it reaches `ECN_HORIZON_NS` (5000000), writes
/// `next_tstamp` (`BPF_EXIST` 2), returning `TC_ACT_SHOT` where that fails,
/// stores it into `skb->tstamp` and returns `TC_ACT_OK`.
/// `prog_tests/test_tc_edt.c` loads `test_tc_edt__open_and_load()` and ends
/// the run where it answers null: the kernel loads the program.
const _: () = {
    static FLOW_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 1, 0);

    #[inline(always)]
    fn throttle_flow(
        skb: *mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        flow_map: &'static BpfMap,
        target_rate: &u64,
        now: u64,
    ) -> u64 {
        let skb = skb.cast::<u8>();
        let key: i32 = 0;
        let key_ptr = ptr::from_ref(&key).cast::<u8>();
        let last_tstamp = bpf_map_lookup_elem(flow_map, key_ptr);
        let delay_ns =
            div64(load32(skb, 0).wrapping_mul(1000000000), *target_rate);
        let mut next_tstamp: u64 = 0;
        if !last_tstamp.is_null() {
            next_tstamp = load64(last_tstamp, 0).wrapping_add(delay_ns);
        }
        let mut tstamp = load64(skb, 152);
        if tstamp < now {
            tstamp = now;
        }
        if next_tstamp <= tstamp {
            if bpf_map_update_elem(
                flow_map,
                key_ptr,
                ptr::from_ref(&tstamp).cast(),
                0,
            )
            .cast_signed()
                != 0
            {
                return 2;
            }
            return 0;
        }
        if next_tstamp.wrapping_sub(now) >= 2000 * 1000 * 1000 {
            return 2;
        }
        if next_tstamp.wrapping_sub(now) >= 5000000 {
            bpf_skb_ecn_set_ce(skb);
        }
        if bpf_map_update_elem(
            flow_map,
            key_ptr,
            ptr::from_ref(&next_tstamp).cast(),
            2,
        )
        .cast_signed()
            != 0
        {
            return 2;
        }
        store64(skb, 152, next_tstamp);
        0
    }

    #[inline(never)]
    fn tc_prog(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        target_rate: &u64,
        now: u64,
    ) -> u64 {
        let flow_map = &FLOW_MAP;
        let skb = ptr::from_mut(context).cast::<u8>();
        if load32(skb, 16) != u64::from(0x0800_u16.to_be()) {
            return 0;
        }
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let data = range.start;
        if data.wrapping_add(14) > data_end {
            return 2;
        }
        let iph = data.wrapping_add(14);
        if iph.wrapping_add(20) > data_end {
            return 2;
        }
        let ihl = offset((load8(iph, 0) & 0xf) * 4);
        if iph.wrapping_add(ihl) > data_end {
            return 2;
        }
        if load8(iph, 9) != 6 {
            return 0;
        }
        let tcp = iph.wrapping_add(ihl);
        if tcp.wrapping_add(20) > data_end {
            return 2;
        }
        if load16(tcp, 0) == u64::from(9000_u16.to_be()) {
            return throttle_flow(skb.cast(), flow_map, target_rate, now);
        }
        0
    }

    pending!(tc_prog => [LinuxSafe, XDP]);
};

/// `progs/xdp_redirect_multi_kern.c:40`, `:69` and `:76`,
/// `xdp_redirect_map_multi_prog`, `xdp_redirect_map_all_prog` and
/// `xdp_devmap_prog`, over the devmap `map_all`, the devmap hash
/// `map_egress` and the hash maps `mac_map` (`__u32` to `__be64`) and
/// `redirect_flags` (`__u16` to `__u64`): the first `xdp` program returns
/// `XDP_DROP` (1) where the Ethernet header passes `data_end`, looks up
/// `bpf_htons(eth->h_proto)` in `redirect_flags`, and redirects through
/// `map_all` with the flags of the map or the default
/// `BPF_F_BROADCAST | BPF_F_EXCLUDE_INGRESS` (8 | 16) at the key 0 for
/// `ETH_P_IP`, with the flags or 0 at the key `ctx->ingress_ifindex` (12)
/// for `ETH_P_IPV6`, and with the flags or `BPF_F_BROADCAST` at the key 0
/// otherwise; the second redirects through `map_egress` at the key 0 with
/// `BPF_F_BROADCAST | BPF_F_EXCLUDE_INGRESS`; the `xdp/devmap` program
/// returns `XDP_DROP` where the Ethernet header passes `data_end`, copies
/// the 6 bytes of the `mac_map` value at `ctx->egress_ifindex` (20) into
/// `eth->h_source` (6) where the lookup answers non-null, and returns
/// `XDP_PASS` (2), inside the `[XDP_ABORTED, XDP_PASS]` a devmap program
/// returns. `prog_tests/test_xdp_veth.c` states `ASSERT_OK_PTR` on
/// `xdp_redirect_multi_kern__open_and_load()`: the kernel loads the three
/// programs.
const _: () = {
    static MAP_ALL: BpfMap = BpfMap::new(BPF_MAP_TYPE_DEVMAP, 4, 4, 1024, 0);
    static REDIRECT_FLAGS: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 2, 8, 16, 0);
    static MAP_EGRESS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_DEVMAP_HASH, 4, 8, 128, 0);
    static MAC_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 128, 0);

    #[inline(never)]
    fn xdp_redirect_map_multi_prog(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let map_all = &raw const MAP_ALL;
        let redirect_flags = &raw const REDIRECT_FLAGS;
        let range = packet.as_ptr_range();
        let if_index = low32(load32(ptr::from_ref(context).cast::<u8>(), 12))
            .cast_signed();
        let eth = range.start;
        let nh_off: usize = 14;
        if range.start.wrapping_add(nh_off) > range.end {
            return 1;
        }
        let h_proto = low16(load16(eth, 12)).swap_bytes();
        let flags_from_map =
            bpf_map_lookup_elem(redirect_flags, ptr::from_ref(&h_proto).cast());
        let pick = |default: u64| {
            if flags_from_map.is_null() {
                default
            } else {
                load64(flags_from_map, 0)
            }
        };
        if h_proto == 0x0800 {
            return bpf_redirect_map(map_all, 0, pick(8 | 16));
        }
        if h_proto == 0x86DD {
            return bpf_redirect_map(
                map_all,
                i64::from(if_index).cast_unsigned(),
                pick(0),
            )
            .cast_signed()
            .cast_unsigned();
        }
        bpf_redirect_map(map_all, 0, pick(8))
    }

    #[inline(never)]
    fn xdp_redirect_map_all_prog(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let map_egress = &raw const MAP_EGRESS;
        bpf_redirect_map(map_egress, 0, 8 | 16)
    }

    #[inline(never)]
    fn xdp_devmap_prog(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_DEVMAP>,
        packet: &mut [u8],
    ) -> u64 {
        let mac_map = &raw const MAC_MAP;
        let range = packet.as_mut_ptr_range();
        let key = low32(load32(ptr::from_ref(context).cast::<u8>(), 20));
        let eth = range.start;
        if range.start.wrapping_add(14) > range.end {
            return bounded(1, 0, 2);
        }
        let mac = bpf_map_lookup_elem(mac_map, ptr::from_ref(&key).cast());
        if !mac.is_null() {
            for i in 0..6_isize {
                store8(eth, 6 + i, load8(mac, i));
            }
        }
        bounded(2, 0, 2)
    }

    holds!(xdp_redirect_map_all_prog => [LinuxSafe, XDP]);
    pending!(xdp_redirect_map_multi_prog, xdp_devmap_prog => [LinuxSafe, XDP]);
};

/// `progs/xdp_redirect_map.c:15` to `:119`, `xdp_redirect_map_0` to
/// `xdp_redirect_map_2`, `xdp_count_0` to `xdp_count_2`, `store_mac_1` and
/// `store_mac_2`, over the devmap `tx_port` (8 entries) and the array maps
/// `rxcnt` (3 `__u64` entries) and `rx_mac` (2 `__be64` entries): the
/// first three `xdp` programs return `bpf_redirect_map(&tx_port, n, 0)`;
/// `xdp_count(xdp, key)` (static) returns `XDP_DROP` where the Ethernet
/// header passes `data_end` and adds 1 to the `rxcnt` value at `key` for an
/// `ETH_P_IP` frame, returning `XDP_PASS`; `store_mac(xdp, id)` (static)
/// returns `XDP_DROP` where the header passes `data_end`, and for an
/// `ETH_P_IP` frame copies the 6 bytes of `eth->h_source` into the zeroed
/// 8-byte local `mac`, writes it at `id` of `rx_mac` and prints `"%s -
/// %x"`, returning `XDP_PASS`. `prog_tests/test_xdp_veth.c` states
/// `ASSERT_OK_PTR` on `xdp_redirect_map__open_and_load()`: the kernel loads
/// the eight programs.
const _: () = {
    static TX_PORT: BpfMap = BpfMap::new(BPF_MAP_TYPE_DEVMAP, 4, 4, 8, 0);
    static RXCNT: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 3, 0);
    static RX_MAC: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 2, 0);

    #[inline(always)]
    fn xdp_count(packet: &[u8], key: u32, rxcnt: &'static BpfMap) -> u64 {
        let range = packet.as_ptr_range();
        let eth = range.start;
        if range.start.wrapping_add(14) > range.end {
            return 1;
        }
        if low16(load16(eth, 12)).swap_bytes() == 0x0800 {
            let count = bpf_map_lookup_elem(rxcnt, ptr::from_ref(&key).cast());
            if !count.is_null() {
                store64(count, 0, load64(count, 0).wrapping_add(1));
            }
        }
        2
    }

    #[inline(always)]
    fn store_mac(packet: &[u8], id: u32, rx_mac: &'static BpfMap) -> u64 {
        let range = packet.as_ptr_range();
        let eth = range.start;
        let key: u32 = id;
        let mut mac = [0_u8; 8];
        if range.start.wrapping_add(14) > range.end {
            return 1;
        }
        if load16(eth, 12) == u64::from(0x0800_u16.to_be()) {
            for i in 0..6_isize {
                store8(mac.as_mut_ptr(), i, load8(eth, 6 + i));
            }
            bpf_map_update_elem(
                rx_mac,
                ptr::from_ref(&key).cast(),
                mac.as_ptr(),
                0,
            );
            let fmt = b"%s - %x\0";
            bpf_trace_printk(fmt.as_ptr(), 8);
        }
        2
    }

    #[inline(never)]
    fn xdp_redirect_map_0(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let tx_port = &raw const TX_PORT;
        bpf_redirect_map(tx_port, 0, 0)
    }

    #[inline(never)]
    fn xdp_redirect_map_1(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let tx_port = &raw const TX_PORT;
        bpf_redirect_map(tx_port, 1, 0)
    }

    #[inline(never)]
    fn xdp_redirect_map_2(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let tx_port = &raw const TX_PORT;
        bpf_redirect_map(tx_port, 2, 0)
    }

    #[inline(never)]
    fn xdp_count_0(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let rxcnt = &RXCNT;
        xdp_count(packet, 0, rxcnt)
    }

    #[inline(never)]
    fn xdp_count_1(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let rxcnt = &RXCNT;
        xdp_count(packet, 1, rxcnt)
    }

    #[inline(never)]
    fn xdp_count_2(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let rxcnt = &RXCNT;
        xdp_count(packet, 2, rxcnt)
    }

    #[inline(never)]
    fn store_mac_1(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let rx_mac = &RX_MAC;
        store_mac(packet, 0, rx_mac)
    }

    #[inline(never)]
    fn store_mac_2(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let rx_mac = &RX_MAC;
        store_mac(packet, 1, rx_mac)
    }

    holds!(
        xdp_redirect_map_0,
        xdp_redirect_map_1,
        xdp_redirect_map_2,
        => [LinuxSafe, XDP]
    );
    pending!(
        xdp_count_0,
        xdp_count_1,
        xdp_count_2,
        store_mac_1,
        store_mac_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/icmp_send.c:21` and `:68`, `egress` and `recursion`, over the
/// `.bss` and `.data` globals `server_port`, `unreach_type`, `unreach_code`,
/// `kfunc_ret`, `target_pid`, `rec_count` and `rec_kfunc_rets[2]`: the
/// `cgroup_skb/egress` program `egress` returns `SK_PASS` (1) where the
/// first byte passes `data_end`, for an IPv4 packet whose 20-byte header
/// passes `data_end`, carries a protocol other than TCP or a `daddr` (16)
/// other than `bpf_htonl(SERVER_IP)` (`0x7F000001`), or whose TCP header (at
/// `ihl * 4`) passes `data_end` or carries a `dest` other than
/// `bpf_htons(server_port)`, for an IPv6 packet whose 40-byte header
/// passes `data_end`, carries a `nexthdr` other than TCP or a `daddr` (24)
/// other than `::1`, or whose TCP header fails the same checks, and for any
/// other version (the high 4 bits of the first byte); it stores
/// `bpf_icmp_send(skb, unreach_type, unreach_code)` into `kfunc_ret` and
/// returns `SK_DROP` (0). `recursion` returns `SK_PASS` where the upper 32
/// bits of `bpf_get_current_pid_tgid()` differ from `target_pid`, where the
/// IPv4 header passes `data_end` or has a `version` other than 4 or a
/// `daddr` other than `SERVER_IP`, for a TCP segment whose header fails the
/// checks, for an ICMP message (`IPPROTO_ICMP` 1) whose 8-byte header passes
/// `data_end` or whose `type` and `code` differ from `unreach_type` and
/// `unreach_code`, and for another protocol; it stores
/// `bpf_icmp_send(skb, unreach_type, unreach_code)` into
/// `rec_kfunc_rets[rec_count & 1]`, adds 1 to `rec_count` with the plain
/// atomic, and returns `SK_PASS` for ICMP and `SK_DROP` otherwise.
/// `prog_tests/icmp_send_kfunc.c` states `ASSERT_OK_PTR` on
/// `icmp_send__open_and_load()`: the kernel loads both programs.
const _: () = {
    #[inline(always)]
    fn tcp_matches(
        tcph: *const u8,
        data_end: *const u8,
        server_port: &u16,
    ) -> bool {
        tcph.wrapping_add(20) <= data_end
            && load16(tcph, 2) == u64::from(server_port.to_be())
    }

    #[inline(never)]
    fn egress(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        packet: &[u8],
        server_port: &u16,
        unreach: [&i32; 2],
        kfunc_ret: &mut i32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let [unreach_type, unreach_code] = unreach;
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        if data.wrapping_add(1) > data_end {
            return bounded(1, 0, 1);
        }
        let version = load8(data, 0) >> 4;
        if version == 4 {
            let iph = data;
            if iph.wrapping_add(20) > data_end
                || load8(iph, 9) != 6
                || load32(iph, 16) != u64::from(0x7F000001_u32.to_be())
            {
                return bounded(1, 0, 1);
            }
            let tcph = iph.wrapping_add(offset((load8(iph, 0) & 0xf) * 4));
            if !tcp_matches(tcph, data_end, server_port) {
                return bounded(1, 0, 1);
            }
        } else if version == 6 {
            let ip6h = data;
            if ip6h.wrapping_add(40) > data_end || load8(ip6h, 6) != 6 {
                return bounded(1, 0, 1);
            }
            if load32(ip6h, 24) != 0
                || load32(ip6h, 28) != 0
                || load32(ip6h, 32) != 0
                || load32(ip6h, 36) != u64::from(0x00000001_u32.to_be())
            {
                return bounded(1, 0, 1);
            }
            let tcph = ip6h.wrapping_add(40);
            if !tcp_matches(tcph, data_end, server_port) {
                return bounded(1, 0, 1);
            }
        } else {
            return bounded(1, 0, 1);
        }
        *kfunc_ret = low32(bpf_icmp_send(
            context,
            i64::from(*unreach_type).cast_unsigned(),
            i64::from(*unreach_code).cast_unsigned(),
        ))
        .cast_signed();
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn recursion(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        packet: &[u8],
        server_port: &u16,
        unreach: [&i32; 2],
        target_pid: &i32,
        rec_count: &AtomicU32,
        rec_kfunc_rets: &mut [i32; 2],
        pid_tgid: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let [unreach_type, unreach_code] = unreach;
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        if (pid_tgid >> 32) != i64::from(*target_pid).cast_unsigned() {
            return bounded(1, 0, 1);
        }
        let iph = data;
        if iph.wrapping_add(20) > data_end || load8(iph, 0) >> 4 != 4 {
            return bounded(1, 0, 1);
        }
        if load32(iph, 16) != u64::from(0x7F000001_u32.to_be()) {
            return bounded(1, 0, 1);
        }
        let protocol = load8(iph, 9);
        let l4 = iph.wrapping_add(offset((load8(iph, 0) & 0xf) * 4));
        if protocol == 6 {
            if !tcp_matches(l4, data_end, server_port) {
                return bounded(1, 0, 1);
            }
        } else if protocol == 1 {
            if l4.wrapping_add(8) > data_end
                || load8(l4, 0) != u64::from(unreach_type.cast_unsigned())
                || load8(l4, 1) != u64::from(unreach_code.cast_unsigned())
            {
                return bounded(1, 0, 1);
            }
        } else {
            return bounded(1, 0, 1);
        }
        let ret = low32(bpf_icmp_send(
            context,
            i64::from(*unreach_type).cast_unsigned(),
            i64::from(*unreach_code).cast_unsigned(),
        ))
        .cast_signed();
        let index = offset(u64::from(rec_count.load(Relaxed) & 1));
        rec_kfunc_rets[index] = ret;
        rec_count.fetch_add(1, Relaxed);
        if load8(iph, 9) == 1 {
            return bounded(1, 0, 1);
        }
        bounded(0, 0, 1)
    }

    pending!(egress, recursion => [LinuxSafe, XDP]);
};

/// `progs/test_tc_link.c:27` to `:111`, `tc1` to `tc8`, over the `.bss`
/// flags `seen_tc1` to `seen_tc8`, `set_type`, `seen_eth`, `seen_host`,
/// `seen_mcast` and the globals `mark`, `prio`, `headroom`, `tailroom`:
/// `tc1` and `tc7` go to `out` for a `protocol` other than `ETH_P_IP` and
/// where `bpf_skb_load_bytes` of the zeroed 14-byte local `eth` fails;
/// `tc1` stores whether `h_proto` reads `ETH_P_IP` into `seen_eth` and
/// whether `pkt_type` (4) reads `PACKET_HOST` (0) into `seen_host`, and for
/// a host packet with `set_type` stores 4 into `h_dest[0]`, writes `eth`
/// back (going to `fail` where that fails) and calls
/// `bpf_skb_change_type(skb, PACKET_MULTICAST)` (2); `tc7` stores whether
/// `pkt_type` reads `PACKET_MULTICAST` into `seen_mcast` and changes the
/// type to `PACKET_HOST` for `h_dest[0]` 4 with `set_type`; at `out` each
/// sets its flag; `tc1` to `tc4` return `TCX_NEXT` (-1) and `tc5` to `tc8`
/// `TCX_PASS` (0); `tc8` reads `skb->dev` (16 of `struct sk_buff`) and its
/// `needed_headroom` (60) and `needed_tailroom` (482) through
/// `BPF_CORE_READ` (`bpf_probe_read_kernel` at the offsets of the x86-64
/// kernel BTF) and stores `skb->mark` and `skb->priority` (32).
/// `prog_tests/tc_links.c` states `ASSERT_OK_PTR` on
/// `test_tc_link__open_and_load()`: the kernel loads the eight programs.
const _: () = {
    #[inline(always)]
    fn probe<T>(pointer: *const T, off: usize, size: u32) -> u64 {
        let mut word = 0_u64;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut word).cast(),
            u64::from(size),
            field_of(pointer, off),
        );
        word
    }

    #[inline(never)]
    fn tc1(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
        seen: [&mut bool; 3],
        set_type: &bool,
    ) -> u64 {
        let [seen_tc1, seen_eth, seen_host] = seen;
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut eth = [0_u8; 14];
        'out: {
            if load32(skb, 16) != u64::from(0x0800_u16.to_be()) {
                break 'out;
            }
            if bpf_skb_load_bytes(skb, 0, eth.as_mut_ptr(), 14).cast_signed()
                != 0
            {
                break 'out;
            }
            *seen_eth =
                load16(eth.as_ptr(), 12) == u64::from(0x0800_u16.to_be());
            *seen_host = load32(skb, 4) == 0;
            if *seen_host && *set_type {
                eth[0] = 4;
                if bpf_skb_store_bytes(skb, 0, eth.as_ptr(), 14, 0)
                    .cast_signed()
                    != 0
                {
                    return i64::from(-1_i32).cast_unsigned();
                }
                bpf_skb_change_type(skb, 2);
            }
        }
        *seen_tc1 = true;
        i64::from(-1_i32).cast_unsigned()
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro seen($($name:ident => $r0:literal;)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_EGRESS>,
                flag: &mut bool,
            ) -> u64 {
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

    #[inline(never)]
    fn tc7(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
        seen: [&mut bool; 2],
        set_type: &bool,
    ) -> u64 {
        let [seen_tc7, seen_mcast] = seen;
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut eth = [0_u8; 14];
        'out: {
            if load32(skb, 16) != u64::from(0x0800_u16.to_be()) {
                break 'out;
            }
            if bpf_skb_load_bytes(skb, 0, eth.as_mut_ptr(), 14).cast_signed()
                != 0
            {
                break 'out;
            }
            if eth[0] == 4 && *set_type {
                *seen_mcast = load32(skb, 4) == 2;
                bpf_skb_change_type(skb, 0);
            }
        }
        *seen_tc7 = true;
        0
    }

    #[inline(never)]
    fn tc8(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_EGRESS>,
        seen_tc8: &mut bool,
        mark_prio: [&mut i32; 2],
        room: [&mut u16; 2],
    ) -> u64 {
        let [mark, prio] = mark_prio;
        let [headroom, tailroom] = room;
        let skb = ptr::from_ref(context).cast::<u8>();
        let dev = ptr::with_exposed_provenance::<kernel::NetDevice>(offset(
            probe(skb.cast::<kernel::SkBuff>(), field!(SkBuff, dev), 8),
        ));
        *seen_tc8 = true;
        *mark = low32(load32(skb, 8)).cast_signed();
        *prio = low32(load32(skb, 32)).cast_signed();
        *headroom = low16(probe(dev, field!(NetDevice, needed_headroom), 2));
        *tailroom = low16(probe(dev, field!(NetDevice, needed_tailroom), 2));
        0
    }

    holds!(tc2, tc3, tc4, tc5, tc6 => [LinuxSafe, XDP]);
    pending!(tc1, tc7, tc8 => [LinuxSafe, XDP]);
};

/// `progs/xdp_metadata.c:39` and `:105`, `rx` and `redirect`, over the
/// XSK map `xsk`, the program array `prog_arr` and the devmap `dev_map`:
/// the `xdp` program `rx` returns `XDP_PASS` (2) unless the frame holds a
/// UDP datagram (an Ethernet header ending before `data_end`, then an IPv4
/// or IPv6 header ending before `data_end` with protocol `IPPROTO_UDP`, then
/// an 8-byte UDP header within `data_end`) to the port `bpf_htons(8080)`;
/// it returns `XDP_DROP` (1) where `bpf_xdp_adjust_meta(ctx,
/// -(int)sizeof(struct xdp_meta))` (-32) fails and where the 32 bytes of
/// `struct xdp_meta` (`rx_timestamp` 0, `rx_hash` 16, `rx_hash_type` 20,
/// `rx_vlan_proto` 24, `rx_vlan_tci` 26) at the new `data_meta` pass `data`; it
/// reads the timestamp into the local `timestamp` (-1), stores 1 into
/// `rx_timestamp` where the kfunc answers 0, writes the hash and the VLAN tag
/// into the metadata through their kfuncs, and returns `bpf_redirect_map(&xsk,
/// ctx->rx_queue_index, XDP_PASS)` (`rx_queue_index` 16); `redirect`
/// returns the same redirect through `dev_map`. `prog_tests/xdp_metadata.c`
/// states `ASSERT_OK(xdp_metadata__load(bpf_obj), "load skeleton")`: the
/// kernel loads both programs.
const _: () = {
    static XSK: BpfMap = BpfMap::new(BPF_MAP_TYPE_XSKMAP, 4, 4, 4, 0);
    static DEV_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_DEVMAP, 4, 8, 1, 0);

    #[inline(never)]
    fn rx(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        buffer: &mut [u8],
        meta: usize,
    ) -> u64 {
        let xsk = &raw const XSK;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let eth = range.start;
        let mut udp: *const u8 = ptr::null();
        if eth.wrapping_add(14) < data_end {
            if load16(eth, 12) == u64::from(0x0800_u16.to_be()) {
                let iph = eth.wrapping_add(14);
                if iph.wrapping_add(20) < data_end && load8(iph, 9) == 17 {
                    udp = iph.wrapping_add(20);
                }
            }
            if load16(eth, 12) == u64::from(0x86DD_u16.to_be()) {
                let ip6h = eth.wrapping_add(14);
                if ip6h.wrapping_add(40) < data_end && load8(ip6h, 6) == 17 {
                    udp = ip6h.wrapping_add(40);
                }
            }
            if !udp.is_null() && udp.wrapping_add(8) > data_end {
                udp = ptr::null();
            }
        }
        if udp.is_null() {
            return 2;
        }
        if load16(udp, 2) != u64::from(8080_u16.to_be()) {
            return 2;
        }
        if bpf_xdp_adjust_meta(ctx, (-32_i64).cast_unsigned()).cast_signed()
            != 0
        {
            return 1;
        }
        let meta = meta.min(buffer.len());
        let range = buffer.as_mut_ptr_range();
        let data_meta = range.start;
        let data = data_meta.wrapping_add(meta);
        if data_meta.wrapping_add(32) > data {
            return 1;
        }
        let meta = data_meta;
        let mut timestamp = (-1_i64).cast_unsigned();
        bpf_xdp_metadata_rx_timestamp(ctx, &raw mut timestamp);
        if timestamp == 0 {
            store64(meta, 0, 1);
        }
        bpf_xdp_metadata_rx_hash(
            ctx,
            meta.wrapping_add(16).cast(),
            meta.wrapping_add(20).cast(),
        );
        bpf_xdp_metadata_rx_vlan_tag(
            ctx,
            meta.wrapping_add(24).cast(),
            meta.wrapping_add(26).cast(),
        );
        bpf_redirect_map(xsk, load32(ctx, 16), 2)
    }

    #[inline(never)]
    fn redirect(context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let dev_map = &raw const DEV_MAP;
        bpf_redirect_map(
            dev_map,
            load32(ptr::from_ref(context).cast::<u8>(), 16),
            2,
        )
        .cast_signed()
        .cast_unsigned()
    }

    holds!(redirect => [LinuxSafe, XDP]);
    pending!(rx => [LinuxSafe, XDP]);
};

/// `progs/xsk_xdp_progs.c:20` to `:124`, `xsk_def_prog`, `xsk_xdp_drop`,
/// `xsk_xdp_populate_metadata`, `xsk_xdp_shared_umem` and
/// `xsk_xdp_adjust_tail`, over the XSK map `xsk` (2 entries), the `.bss`
/// statics `idx` and `drop_idx` and the globals `adjust_value` and `count`:
/// `xsk_def_prog` returns `bpf_redirect_map(&xsk, 0, XDP_DROP)`;
/// `xsk_xdp_drop` returns `XDP_DROP` (1) where `drop_idx++ % 2` holds
/// nonzero and redirects otherwise; `xsk_xdp_populate_metadata` returns
/// `XDP_DROP` where `bpf_xdp_adjust_meta(xdp, -(int)sizeof(struct
/// xdp_info))` (-32, the `aligned(32)` struct) fails or the 32 bytes at
/// `data_meta` pass `data`, stores `count++` into its `count` (0) and
/// redirects; `xsk_xdp_shared_umem` returns `XDP_DROP` where the Ethernet
/// header passes `data_end`, stores `h_dest[5] / 2` into `idx`, returns
/// `XDP_DROP` where `idx` passes `MAX_SOCKETS` (2) and redirects at `idx`;
/// `xsk_xdp_adjust_tail` returns `XDP_DROP` where `bpf_xdp_get_buff_len`
/// answers 0, where `bpf_xdp_adjust_tail(xdp, adjust_value)` answers a
/// negative value other than `-EOPNOTSUPP` (-95, for which it stores -95
/// into `adjust_value` and redirects) and where the new length differs from
/// the old plus `adjust_value`, and for a grown packet stores
/// `__constant_htonl(words_to_end)` (`(len - PKT_HDR_ALIGN) / 4 - 1`,
/// `PKT_HDR_ALIGN` 16) into its last 4 bytes through `bpf_xdp_store_bytes`,
/// then redirects. `prog_tests/test_xsk.c` loads
/// `xsk_xdp_progs__open_and_load()` for every interface and ends the run where
/// it answers an error: the kernel loads the five programs.
const _: () = {
    static XSK: BpfMap = BpfMap::new(BPF_MAP_TYPE_XSKMAP, 4, 4, 2, 0);

    #[inline(never)]
    fn xsk_def_prog(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let xsk = &raw const XSK;
        bpf_redirect_map(xsk, 0, 1)
    }

    #[inline(never)]
    fn xsk_xdp_drop(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        drop_idx: &mut u32,
    ) -> u64 {
        let xsk = &raw const XSK;
        let index = *drop_idx;
        *drop_idx = index.wrapping_add(1);
        if index % 2 != 0 {
            return 1;
        }
        bpf_redirect_map(xsk, 0, 1)
    }

    #[inline(never)]
    fn xsk_xdp_populate_metadata(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &mut [u8],
        meta: usize,
        count: &mut i32,
    ) -> u64 {
        let xsk = &raw const XSK;
        let context = ptr::from_ref(context).cast::<u8>();
        if bpf_xdp_adjust_meta(context, (-32_i64).cast_unsigned()).cast_signed()
            != 0
        {
            return 1;
        }
        let meta = meta.min(buffer.len());
        let range = buffer.as_mut_ptr_range();
        let data_meta = range.start;
        let data = data_meta.wrapping_add(meta);
        if data_meta.wrapping_add(32) > data {
            return 1;
        }
        let value = *count;
        *count = value.wrapping_add(1);
        store64(data_meta, 0, i64::from(value).cast_unsigned());
        bpf_redirect_map(xsk, 0, 1)
    }

    #[inline(never)]
    fn xsk_xdp_shared_umem(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        idx: &mut u32,
    ) -> u64 {
        let xsk = &raw const XSK;
        let range = packet.as_ptr_range();
        let eth = range.start;
        if eth.wrapping_add(14) > range.end {
            return 1;
        }
        *idx = low32(load8(eth, 5)) / 2;
        if *idx > 2 {
            return 1;
        }
        bpf_redirect_map(xsk, u64::from(*idx), 1)
    }

    #[inline(never)]
    fn xsk_xdp_adjust_tail(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        adjust_value: &mut i32,
    ) -> u64 {
        let xsk = &raw const XSK;
        let context = ptr::from_ref(context).cast::<u8>();
        let buff_len = low32(bpf_xdp_get_buff_len(context));
        if buff_len == 0 {
            return 1;
        }
        let ret = low32(bpf_xdp_adjust_tail(
            context,
            i64::from(*adjust_value).cast_unsigned(),
        ))
        .cast_signed();
        if ret < 0 {
            if ret == -95 {
                *adjust_value = -95;
                return bpf_redirect_map(xsk, 0, 1);
            }
            return 1;
        }
        let curr_buff_len = low32(bpf_xdp_get_buff_len(context));
        if curr_buff_len != buff_len.wrapping_add(adjust_value.cast_unsigned())
        {
            return 1;
        }
        if curr_buff_len > buff_len {
            let len = curr_buff_len.wrapping_sub(16);
            let words_to_end = (len / 4).wrapping_sub(1);
            let seq_num = words_to_end.to_be();
            bpf_xdp_store_bytes(
                context,
                u64::from(curr_buff_len.wrapping_sub(4)),
                (&raw const seq_num).cast(),
                4,
            );
        }
        bpf_redirect_map(xsk, 0, 1)
    }

    holds!(xsk_def_prog, xsk_xdp_drop => [LinuxSafe, XDP]);
    pending!(
        xsk_xdp_populate_metadata,
        xsk_xdp_shared_umem,
        xsk_xdp_adjust_tail,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_xdp_do_redirect.c:31` to `:120`, `xdp_redirect`,
/// `xdp_count_pkts`, `xdp_redirect_to_111`, `xdp_redirect_to_222` and
/// `tc_count_pkts`, over the `.rodata` `ifindex_out`, `ifindex_in` and
/// `expect_dst` the loader writes and the `volatile` globals
/// `pkts_seen_xdp`, `pkts_seen_zero`, `pkts_seen_tc` and `retcode`
/// (`XDP_REDIRECT`, 4): `xdp_redirect` reads the buffer from `data_meta`,
/// keeps `ret = retcode`, and returns `XDP_ABORTED` (0) where the payload
/// byte at `HDR_SZ` (`14 + 40 + 8`) passes `data_end`, where
/// `ingress_ifindex` (12) differs from `ifindex_in`, where the 4-byte
/// metadata passes `data` or differs from `0x42`; it adds 1 to
/// `pkts_seen_zero` for a payload of `MARK_XMIT` (0), stores `MARK_IN`
/// (`0x42`), returns `XDP_ABORTED` where `bpf_xdp_adjust_meta(xdp,
/// sizeof(__u64))` fails, takes 1 from a `retcode` above `XDP_PASS`, and
/// returns `bpf_redirect(ifindex_out, 0)` for `ret` `XDP_REDIRECT` and
/// `ret` otherwise; `check_pkt` (static) answers false where the payload
/// passes `data_end` or the IPv6 `nexthdr` (14 + 6) differs from
/// `IPPROTO_UDP` or the payload from `MARK_IN`, and otherwise stores `mark`
/// into the payload; `xdp_count_pkts` adds 1 to `pkts_seen_xdp` where it
/// answers true for `MARK_XMIT` and returns `XDP_DROP` (1); the redirect
/// programs return `bpf_redirect(111, 0)` and `bpf_redirect(222, 0)`;
/// `tc_count_pkts` adds 1 to `pkts_seen_tc` where `check_pkt` answers true
/// for `MARK_SKB` (`0x45`) and returns 0. `prog_tests/xdp_do_redirect.c`
/// states `ASSERT_OK(test_xdp_do_redirect__load(skel), "load")`: the kernel
/// loads the five programs.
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
    fn xdp_redirect(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &mut [u8],
        meta: usize,
        ifindexes: [&i32; 2],
        pkts_seen_zero: &mut i32,
        retcode: &mut i32,
    ) -> u64 {
        let [ifindex_out, ifindex_in] = ifindexes;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let meta = meta.min(buffer.len());
        let range = buffer.as_mut_ptr_range();
        let metadata = range.start;
        let data = metadata.wrapping_add(meta);
        let data_end = range.end;
        let payload = data.wrapping_add(14 + 40 + 8);
        let ret = *retcode;
        if payload.wrapping_add(1) > data_end {
            return 0;
        }
        if load32(ctx, 12) != u64::from(ifindex_in.cast_unsigned()) {
            return 0;
        }
        if metadata.wrapping_add(4) > data {
            return 0;
        }
        if load32(metadata, 0) != 0x42 {
            return 0;
        }
        if load8(payload, 0) == 0 {
            *pkts_seen_zero = pkts_seen_zero.wrapping_add(1);
        }
        store8(payload, 0, 0x42);
        if bpf_xdp_adjust_meta(ctx, 8).cast_signed() != 0 {
            return 0;
        }
        if *retcode > 2 {
            *retcode = retcode.wrapping_sub(1);
        }
        if ret == 4 {
            return bpf_redirect(u64::from(ifindex_out.cast_unsigned()), 0)
                .cast_signed()
                .cast_unsigned();
        }
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn xdp_count_pkts(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
        pkts_seen_xdp: &mut i32,
    ) -> u64 {
        if check_pkt(packet, 0) {
            *pkts_seen_xdp = pkts_seen_xdp.wrapping_add(1);
        }
        1
    }

    #[inline(never)]
    fn xdp_redirect_to_111(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        bpf_redirect(111, 0)
    }

    #[inline(never)]
    fn xdp_redirect_to_222(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        bpf_redirect(222, 0)
    }

    #[inline(never)]
    fn tc_count_pkts(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
        pkts_seen_tc: &mut i32,
    ) -> u64 {
        if check_pkt(packet, 0x45) {
            *pkts_seen_tc = pkts_seen_tc.wrapping_add(1);
        }
        0
    }

    holds!(xdp_redirect_to_111, xdp_redirect_to_222 => [LinuxSafe, XDP]);
    pending!(xdp_redirect, xdp_count_pkts, tc_count_pkts => [LinuxSafe, XDP]);
};

/// `progs/test_tc_change_tail_pmtu.c:29`, `change_tail_icmp`, over the
/// `.bss` globals `server_port`, `pmtu`, `change_tail_ret` (`.data`, 1),
/// `adjust_room_ret`, `icmp_sent` and `icmp_err`: the `tc/egress` program
/// returns `TCX_PASS` (0) where `icmp_sent` or `icmp_err` holds true, where
/// the Ethernet, IPv4 or TCP header passes `data_end`, for an `h_proto`
/// other than `ETH_P_IP`, an `ihl` other than 5, a protocol other than TCP,
/// a `dest` other than `server_port` and a `bpf_ntohs(ip->tot_len)` within
/// `sizeof(*ip) + tcp->doff * 4`; it keeps both MAC addresses and both IP
/// addresses, stores `bpf_skb_change_tail(skb, ETH_HLEN + ICMP_SAMPLE_LEN,
/// 0)` (14 + 28) into `change_tail_ret` (setting `icmp_err` and returning
/// `TCX_PASS` where it answers nonzero) and `bpf_skb_adjust_room(skb,
/// ICMP_HDRS_LEN, BPF_ADJ_ROOM_MAC, BPF_F_ADJ_ROOM_NO_CSUM_RESET)` (28, 1,
/// 32) into `adjust_room_ret` (setting `icmp_err` and returning `TCX_DROP`
/// (2) where it answers nonzero); it reads the packet the helpers leave,
/// returns `TCX_DROP` with `icmp_err` where the ICMP header and its 28-byte
/// sample pass `data_end`, swaps the MAC addresses, writes the zeroed ICMP
/// header (`ICMP_DEST_UNREACH` 3, `ICMP_FRAG_NEEDED` 4, `mtu` 6
/// `bpf_htons(pmtu)`) and the zeroed IPv4 header (`version` 4, `ihl` 5,
/// `ttl` 64, `IPPROTO_ICMP` 1, `tot_len` `bpf_htons(28 + 28)`, the swapped
/// addresses), folds `bpf_csum_diff(NULL, 0, icmp, 36, 0)` and
/// `bpf_csum_diff(NULL, 0, ip, 20, 0)` into the checksums (`csum_fold`),
/// sets `icmp_sent` and returns `bpf_redirect(skb->ifindex, BPF_F_INGRESS)`.
/// `prog_tests/tc_change_tail_pmtu.c` states `ASSERT_OK_PTR` on
/// `test_tc_change_tail_pmtu__open_and_load()`: the kernel loads the
/// program.
const _: () = {
    #[inline(always)]
    fn csum_fold(csum: u32) -> u16 {
        let mut csum = csum;
        csum = (csum & 0xffff) + (csum >> 16);
        csum = (csum & 0xffff) + (csum >> 16);
        !low16(u64::from(csum))
    }

    #[inline(never)]
    fn change_tail_icmp(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_EGRESS>,
        packet: &[u8],
        pulled: &mut [u8],
        ports: [&u16; 2],
        rets: [&mut i64; 2],
        flags: [&mut bool; 2],
    ) -> u64 {
        let [server_port, pmtu] = ports;
        let [change_tail_ret, adjust_room_ret] = rets;
        let [icmp_sent, icmp_err] = flags;
        let skb = ptr::from_ref(context).cast::<u8>();
        if *icmp_sent || *icmp_err {
            return 0;
        }
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let eth = range.start;
        if eth.wrapping_add(14) > data_end {
            return 0;
        }
        if load16(eth, 12) != u64::from(0x0800_u16.to_be()) {
            return 0;
        }
        let ip = eth.wrapping_add(14);
        if ip.wrapping_add(20) > data_end {
            return 0;
        }
        if load8(ip, 0) & 0xf != 5 || load8(ip, 9) != 6 {
            return 0;
        }
        let tcp = ip.wrapping_add(20);
        if tcp.wrapping_add(20) > data_end {
            return 0;
        }
        if load16(tcp, 2) != u64::from(*server_port) {
            return 0;
        }
        let doff = (load16(tcp, 12) >> 4) & 0xf;
        if u64::from(low16(load16(ip, 2)).swap_bytes()) <= 20 + doff * 4 {
            return 0;
        }
        let mut smac = [0_u8; 6];
        let mut dmac = [0_u8; 6];
        for i in 0..6_isize {
            store8(smac.as_mut_ptr(), i, load8(eth, 6 + i));
            store8(dmac.as_mut_ptr(), i, load8(eth, i));
        }
        let saddr = load32(ip, 12);
        let daddr = load32(ip, 16);
        *change_tail_ret =
            bpf_skb_change_tail(skb, u64::from(14_u32 + 28), 0).cast_signed();
        if *change_tail_ret != 0 {
            *icmp_err = true;
            return 0;
        }
        *adjust_room_ret = bpf_skb_adjust_room(skb, 28, 1, 32).cast_signed();
        if *adjust_room_ret != 0 {
            *icmp_err = true;
            return 2;
        }
        let range = pulled.as_mut_ptr_range();
        let data_end = range.end;
        let eth = range.start;
        let ip = eth.wrapping_add(14);
        let icmp = ip.wrapping_add(20);
        if icmp.wrapping_add(8 + 28) > data_end {
            *icmp_err = true;
            return 2;
        }
        for i in 0..6_isize {
            store8(eth, i, load8(smac.as_ptr(), i));
            store8(eth, 6 + i, load8(dmac.as_ptr(), i));
        }
        store64(icmp, 0, 0);
        store8(icmp, 0, 3);
        store8(icmp, 1, 4);
        store16(icmp, 6, u64::from(pmtu.to_be()));
        store64(ip, 0, 0);
        store64(ip, 8, 0);
        store32(ip, 16, 0);
        store8(ip, 0, (load8(ip, 0) & 0x0f) | (4 << 4));
        store8(ip, 0, (load8(ip, 0) & 0xf0) | 5);
        store8(ip, 8, 64);
        store8(ip, 9, 1);
        store16(ip, 2, u64::from((28_u16 + 28).to_be()));
        store32(ip, 12, daddr);
        store32(ip, 16, saddr);
        let csum = low32(bpf_csum_diff(
            ptr::null(),
            0,
            icmp,
            u64::from(8_u32 + 28),
            0,
        ));
        store16(icmp, 2, u64::from(csum_fold(csum)));
        let csum = low32(bpf_csum_diff(ptr::null(), 0, ip, 20, 0));
        store16(ip, 10, u64::from(csum_fold(csum)));
        *icmp_sent = true;
        bpf_redirect(u64::from(low32(load32(skb, 40))), 1)
    }

    pending!(change_tail_icmp => [LinuxSafe, XDP]);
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
    const IP6_SRC: [u8; 16] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0xde, 0xad,
        0xbe, 0xef, 0xca, 0xfe,
    ];
    const IP6_DST: [u8; 16] = [
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xde, 0xad,
        0xbe, 0xef, 0xca, 0xfe,
    ];

    #[inline(always)]
    fn is_remote_ep_v4(packet: &[u8], addr: u32) -> bool {
        let range = packet.as_ptr_range();
        if range.start.wrapping_add(14) > range.end {
            return false;
        }
        let ip4h = range.start.wrapping_add(14);
        if ip4h.wrapping_add(20) > range.end {
            return false;
        }
        load32(ip4h, 16) == u64::from(addr)
    }

    #[inline(always)]
    fn is_remote_ep_v6(packet: &[u8], addr: [u8; 16]) -> bool {
        let range = packet.as_ptr_range();
        if range.start.wrapping_add(14) > range.end {
            return false;
        }
        let ip6h = range.start.wrapping_add(14);
        if ip6h.wrapping_add(40) > range.end {
            return false;
        }
        let a = addr.as_ptr();
        load32(ip6h, 24) == load32(a, 0)
            && load32(ip6h, 28) == load32(a, 4)
            && load32(ip6h, 32) == load32(a, 8)
            && load32(ip6h, 36) == load32(a, 12)
    }

    #[inline(always)]
    fn redirect_to(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        ip4: u32,
        ip6: [u8; 16],
        ifindex: u32,
    ) -> u64 {
        let skb = skb.cast::<u8>();
        let protocol = load32(skb, 16);
        let redirect = if protocol == u64::from(0x0800_u16.to_be()) {
            is_remote_ep_v4(packet, ip4.to_be())
        } else if protocol == u64::from(0x86DD_u16.to_be()) {
            is_remote_ep_v6(packet, ip6)
        } else {
            false
        };
        if !redirect {
            return 0;
        }
        let zero = [0_u8; 12];
        if bpf_skb_store_bytes(skb, 0, zero.as_ptr(), 12, 0).cast_signed() < 0 {
            return 2;
        }
        bpf_redirect_neigh(u64::from(ifindex), ptr::null(), 0, 0)
    }

    #[inline(never)]
    fn tc_chk(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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

    #[inline(never)]
    fn tc_dst(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        ifindex_src: &u32,
    ) -> u64 {
        redirect_to(
            ptr::from_ref(context),
            packet,
            0xac100164,
            IP6_SRC,
            *ifindex_src,
        )
    }

    #[inline(never)]
    fn tc_src(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        ifindex_dst: &u32,
    ) -> u64 {
        redirect_to(
            ptr::from_ref(context),
            packet,
            0xac100264,
            IP6_DST,
            *ifindex_dst,
        )
    }

    pending!(tc_chk, tc_dst, tc_src => [LinuxSafe, XDP]);
};

/// `progs/test_tc_neigh_fib.c:69` to `:146`, `tc_chk`, `tc_dst` and
/// `tc_src`: `tc_chk` reads as in `progs/test_tc_neigh.c`; `tc_dst` and
/// `tc_src` return `tc_redir(skb)`, which fills the 64-byte `struct
/// bpf_fib_lookup fib_params = { .ifindex = skb->ingress_ifindex }`
/// (`family` 0, `l4_protocol` 1, `tot_len` 6, `ifindex` 8,
/// `tos` and `flowinfo` 12, `ipv4_src` and `ipv6_src` 16, `ipv4_dst` and
/// `ipv6_dst` 32, `smac` 52, `dmac` 58) from the IPv4 header
/// (`fill_fib_params_v4`: `AF_INET`, `tos`, `protocol`, zero ports,
/// `bpf_ntohs(tot_len)`, the addresses) or the IPv6 header
/// (`fill_fib_params_v6`: `AF_INET6`, zero `flowinfo`, `nexthdr`, zero
/// ports, `bpf_ntohs(payload_len)`, the 16-byte addresses), each -1 where a
/// header passes `data_end`; it returns `TC_ACT_OK` (0) where the fill
/// answers nonzero or the protocol is neither, and where `bpf_fib_lookup(skb,
/// &fib_params, sizeof(fib_params), 0)` answers `BPF_FIB_LKUP_RET_NOT_FWDED`
/// (4) or a negative value; it returns `TC_ACT_SHOT` (2) where zeroing the
/// 12 MAC bytes fails; for `BPF_FIB_LKUP_RET_NO_NEIGH` (7) it returns
/// `bpf_redirect_neigh(fib_params.ifindex, &nh_params, sizeof(nh_params),
/// 0)` with the 20-byte `struct bpf_redir_neigh` (`nh_family` 0 from
/// `family`, `ipv6_nh` 4 from `ipv6_dst`), for `BPF_FIB_LKUP_RET_SUCCESS`
/// (0) it returns `TC_ACT_SHOT` where the Ethernet header of the packet the
/// lookup leaves passes `data_end`, copies `dmac` and `smac` into it and
/// returns `bpf_redirect(fib_params.ifindex, 0)`, and returns `TC_ACT_SHOT`
/// otherwise. `prog_tests/tc_redirect.c` states
/// `ASSERT_OK(test_tc_neigh_fib__load(skel), "test_tc_neigh_fib__load")`:
/// the kernel loads the three programs.
const _: () = {
    #[inline(always)]
    fn fill_fib_params_v4(packet: &[u8], fib_params: *mut u8) -> i32 {
        let range = packet.as_ptr_range();
        if range.start.wrapping_add(14) > range.end {
            return -1;
        }
        let ip4h = range.start.wrapping_add(14);
        if ip4h.wrapping_add(20) > range.end {
            return -1;
        }
        store8(fib_params, 0, 2);
        store8(fib_params, 12, load8(ip4h, 1));
        store8(fib_params, 1, load8(ip4h, 9));
        store16(fib_params, 2, 0);
        store16(fib_params, 4, 0);
        store16(
            fib_params,
            6,
            u64::from(low16(load16(ip4h, 2)).swap_bytes()),
        );
        store32(fib_params, 16, load32(ip4h, 12));
        store32(fib_params, 32, load32(ip4h, 16));
        0
    }

    #[inline(always)]
    fn fill_fib_params_v6(packet: &[u8], fib_params: *mut u8) -> i32 {
        let range = packet.as_ptr_range();
        if range.start.wrapping_add(14) > range.end {
            return -1;
        }
        let ip6h = range.start.wrapping_add(14);
        if ip6h.wrapping_add(40) > range.end {
            return -1;
        }
        store8(fib_params, 0, 10);
        store32(fib_params, 12, 0);
        store8(fib_params, 1, load8(ip6h, 6));
        store16(fib_params, 2, 0);
        store16(fib_params, 4, 0);
        store16(
            fib_params,
            6,
            u64::from(low16(load16(ip6h, 4)).swap_bytes()),
        );
        for i in 0..4_isize {
            store32(fib_params, 16 + 4 * i, load32(ip6h, 8 + 4 * i));
            store32(fib_params, 32 + 4 * i, load32(ip6h, 24 + 4 * i));
        }
        0
    }

    #[inline(always)]
    fn tc_redir(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        pulled: &mut [u8],
    ) -> u64 {
        let skb = skb.cast::<u8>();
        let mut fib_params = [0_u8; 64];
        let fib = fib_params.as_mut_ptr();
        store32(fib, 8, load32(skb, 36));
        let protocol = load32(skb, 16);
        let mut ret: i32 = -1;
        if protocol == u64::from(0x0800_u16.to_be()) {
            ret = fill_fib_params_v4(packet, fib);
        } else if protocol == u64::from(0x86DD_u16.to_be()) {
            ret = fill_fib_params_v6(packet, fib);
        }
        if ret != 0 {
            return 0;
        }
        let ret = low32(bpf_fib_lookup(skb, fib, 64, 0)).cast_signed();
        if ret == 4 || ret < 0 {
            return 0;
        }
        let zero = [0_u8; 12];
        if bpf_skb_store_bytes(skb, 0, zero.as_ptr(), 12, 0).cast_signed() < 0 {
            return 2;
        }
        if ret == 7 {
            let mut nh_params = [0_u8; 20];
            let nh = nh_params.as_mut_ptr();
            store32(nh, 0, load8(fib, 0));
            for i in 0..4_isize {
                store32(nh, 4 + 4 * i, load32(fib, 32 + 4 * i));
            }
            return bpf_redirect_neigh(
                u64::from(low32(load32(fib, 8))),
                nh_params.as_ptr(),
                20,
                0,
            )
            .cast_signed()
            .cast_unsigned();
        } else if ret == 0 {
            let range = pulled.as_mut_ptr_range();
            let eth = range.start;
            if eth.wrapping_add(14) > range.end {
                return 2;
            }
            for i in 0..6_isize {
                store8(eth, i, load8(fib, 58 + i));
                store8(eth, 6 + i, load8(fib, 52 + i));
            }
            return bpf_redirect(u64::from(low32(load32(fib, 8))), 0);
        }
        2
    }

    #[inline(never)]
    fn tc_chk(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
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

    #[inline(never)]
    fn tc_dst(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        pulled: &mut [u8],
    ) -> u64 {
        tc_redir(ptr::from_ref(context), packet, pulled)
    }

    #[inline(never)]
    fn tc_src(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        pulled: &mut [u8],
    ) -> u64 {
        tc_redir(ptr::from_ref(context), packet, pulled)
    }

    pending!(tc_chk, tc_dst, tc_src => [LinuxSafe, XDP]);
};

/// `progs/test_pkt_access.c:30` to `:151`, `test_pkt_access` with the
/// static `__noinline` `test_pkt_access_subprog1` (`skb->len * 2`) and
/// `test_pkt_access_subprog2` (`skb->len * val`) and the global
/// `__noinline` `get_skb_len`, `get_constant` (`val - 122`),
/// `test_pkt_access_subprog3` (`get_skb_len(skb) * get_skb_ifindex(val,
/// skb, get_constant(123))`), `get_skb_ifindex` (`skb->ifindex * val *
/// var`) and `test_pkt_write_access_subprog`; `get_skb_len` and
/// `get_skb_ifindex` each hold the zeroed frame array `volatile char
/// buf[MAX_STACK]` (`512 - 2 * 32`, 448 bytes, `__sink(buf[MAX_STACK -
/// 1])`); `test_pkt_write_access_subprog` returns -1 where `off` passes
/// `sizeof(struct ethhdr) + sizeof(struct ipv6hdr)` (54) or the TCP header
/// at `data + off` passes `data_end`, and otherwise adds 1 to its `check`
/// (16) and returns 0. The `tc` program returns `TC_ACT_SHOT` (2) where the
/// Ethernet header, the IPv4 header (`tcp` at `ihl * 4` past it, `proto`
/// its `protocol`) or the IPv6 header (`tcp` 40 bytes past it, `proto` its
/// `nexthdr`) passes `data_end`, and where the three subprograms answer
/// other than `skb->len * 2`, `skb->len * 2` and `skb->len * 3 *
/// skb->ifindex`; for a non-null `tcp` it returns `TC_ACT_SHOT` where
/// `test_pkt_write_access_subprog(skb, (void *)tcp - data)` answers nonzero,
/// where `tcp + 20` passes `data_end` or `proto` differs from 6, and where
/// `tcp + 18` passes `data_end`, and `TC_ACT_OK` (0) for an `urg_ptr` (18)
/// of 123; it returns `TC_ACT_UNSPEC` (-1). `prog_tests/dynptr.c` and
/// `prog_tests/kfree_skb.c` state `ASSERT_OK(err, ...)` on
/// `bpf_prog_test_load("./test_pkt_access.bpf.o", BPF_PROG_TYPE_SCHED_CLS,
/// ...)` and `prog_tests/prog_run_opts.c` loads
/// `test_pkt_access__open_and_load()`: the kernel loads the program.
const _: () = {
    const MAX_STACK: usize = 512 - 2 * 32;

    #[inline(never)]
    fn test_pkt_access_subprog1(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        low32(load32(ptr::from_ref(skb).cast::<u8>(), 0))
            .wrapping_mul(2)
            .cast_signed()
    }

    #[inline(never)]
    fn test_pkt_access_subprog2(
        val: i32,
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> i32 {
        low32(load32(ptr::from_ref(skb).cast::<u8>(), 0))
            .wrapping_mul(val.cast_unsigned())
            .cast_signed()
    }

    #[inline(never)]
    fn get_skb_len(skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        let buf = [0_u8; MAX_STACK];
        let _sink = buf[MAX_STACK - 1];
        low32(load32(ptr::from_ref(skb).cast::<u8>(), 0)).cast_signed()
    }

    #[inline(never)]
    fn get_constant(val: i64) -> i32 {
        global();
        low32(val.wrapping_sub(122).cast_unsigned()).cast_signed()
    }

    #[inline(never)]
    fn get_skb_ifindex(
        val: i32,
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        var: i32,
    ) -> i32 {
        global();
        let buf = [0_u8; MAX_STACK];
        let _sink = buf[MAX_STACK - 1];
        low32(load32(ptr::from_ref(skb).cast::<u8>(), 40))
            .cast_signed()
            .wrapping_mul(val)
            .wrapping_mul(var)
    }

    #[inline(never)]
    fn test_pkt_access_subprog3(
        val: i32,
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> i32 {
        global();
        get_skb_len(skb).wrapping_mul(get_skb_ifindex(
            val,
            skb,
            get_constant(123),
        ))
    }

    #[inline(never)]
    fn test_pkt_write_access_subprog(
        _skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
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
    fn test_pkt_access(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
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
        if test_pkt_access_subprog3(3, skb).cast_unsigned()
            != len.wrapping_mul(3).wrapping_mul(ifindex)
        {
            return 2;
        }
        if !tcp.is_null() {
            let off = low32(address(tcp).wrapping_sub(address(data)));
            if test_pkt_write_access_subprog(skb, data, data_end, off) != 0 {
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

    pending!(test_pkt_access => [LinuxSafe, XDP]);
};

/// `progs/xdp_flowtable.c:66`, `xdp_flowtable_do_lookup`, over the array
/// map `stats` (one `__u32` entry): the `xdp.frags` program returns
/// `XDP_DROP` (1) where the Ethernet header passes `data_end`; for
/// `ETH_P_IP` it returns `XDP_PASS` (2) where the 4-byte `struct
/// flow_ports___local` past the 20-byte IPv4 header passes `data_end`, where
/// `xdp_flowtable_offload_check_iphdr` answers false (`frag_off` (6) masked
/// by `bpf_htons(IP_MF | IP_OFFSET)` (`0x2000 | 0x1fff`) nonzero, `ihl * 4`
/// other than 20, `ttl` (8) at most 1) and where
/// `xdp_flowtable_offload_check_tcp_state` answers false (a TCP header past
/// `data_end` or with `fin` or `rst`), and fills `tuple` (`AF_INET`, `tos`,
/// `protocol`, `bpf_ntohs(tot_len)`, the addresses, the ports); for
/// `ETH_P_IPV6` it returns `XDP_PASS` where the ports past the 40-byte header
/// pass `data_end`, for a `hop_limit` (7) at most 1 and where the TCP check
/// fails, and fills `tuple` (`AF_INET6`, `nexthdr`,
/// `bpf_ntohs(payload_len)`, the 16-byte addresses, the ports); it returns
/// `XDP_PASS` for another `h_proto` and where `bpf_xdp_flow_lookup(ctx,
/// &tuple, &opts, sizeof(opts))` answers null, and otherwise adds 1 to the
/// `stats` value at the key 0 (`__sync_add_and_fetch`, the plain atomic)
/// where it answers non-null, returning `XDP_PASS`.
/// `prog_tests/xdp_flowtable.c` states `ASSERT_OK_PTR` on
/// `xdp_flowtable__open_and_load()`: the kernel loads the program.
const _: () = {
    static STATS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(always)]
    fn xdp_flowtable_offload_check_iphdr(iph: *const u8) -> bool {
        if load16(iph, 6) & u64::from((0x2000_u16 | 0x1fff).to_be()) != 0 {
            return false;
        }
        if (load8(iph, 0) & 0xf) * 4 != 20 {
            return false;
        }
        if load8(iph, 8) <= 1 {
            return false;
        }
        true
    }

    #[inline(always)]
    fn xdp_flowtable_offload_check_tcp_state(
        ports: *const u8,
        data_end: *const u8,
        proto: u64,
    ) -> bool {
        if proto == 6 {
            let tcph = ports;
            if tcph.wrapping_add(20) > data_end {
                return false;
            }
            let bits = load16(tcph, 12);
            if (bits >> 8) & 1 != 0 || (bits >> 10) & 1 != 0 {
                return false;
            }
        }
        true
    }

    #[inline(never)]
    fn xdp_flowtable_do_lookup(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let stats = &raw const STATS;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let mut opts = [0_u8; 4];
        let mut tuple = [0_u8; 64];
        let t = tuple.as_mut_ptr();
        store32(t, 8, load32(ctx, 12));
        let eth = data;
        let key: u32 = 0;
        if eth.wrapping_add(14) > data_end {
            return 1;
        }
        let h_proto = load16(eth, 12);
        if h_proto == u64::from(0x0800_u16.to_be()) {
            let iph = data.wrapping_add(14);
            let ports = iph.wrapping_add(20);
            if ports.wrapping_add(4) > data_end {
                return 2;
            }
            if !xdp_flowtable_offload_check_iphdr(iph) {
                return 2;
            }
            if !xdp_flowtable_offload_check_tcp_state(
                ports,
                data_end,
                load8(iph, 9),
            ) {
                return 2;
            }
            store8(t, 0, 2);
            store8(t, 12, load8(iph, 1));
            store8(t, 1, load8(iph, 9));
            store16(t, 6, u64::from(low16(load16(iph, 2)).swap_bytes()));
            store32(t, 16, load32(iph, 12));
            store32(t, 32, load32(iph, 16));
            store16(t, 2, load16(ports, 0));
            store16(t, 4, load16(ports, 2));
        } else if h_proto == u64::from(0x86dd_u16.to_be()) {
            let ip6h = data.wrapping_add(14);
            let ports = ip6h.wrapping_add(40);
            if ports.wrapping_add(4) > data_end {
                return 2;
            }
            if load8(ip6h, 7) <= 1 {
                return 2;
            }
            if !xdp_flowtable_offload_check_tcp_state(
                ports,
                data_end,
                load8(ip6h, 6),
            ) {
                return 2;
            }
            store8(t, 0, 10);
            store8(t, 1, load8(ip6h, 6));
            store16(t, 6, u64::from(low16(load16(ip6h, 4)).swap_bytes()));
            for i in 0..4_isize {
                store32(t, 16 + 4 * i, load32(ip6h, 8 + 4 * i));
                store32(t, 32 + 4 * i, load32(ip6h, 24 + 4 * i));
            }
            store16(t, 2, load16(ports, 0));
            store16(t, 4, load16(ports, 2));
        } else {
            return 2;
        }
        let tuplehash = bpf_xdp_flow_lookup(ctx, t, opts.as_mut_ptr(), 4);
        if tuplehash.is_null() {
            return 2;
        }
        let val = bpf_map_lookup_elem(stats, ptr::from_ref(&key).cast());
        if !val.is_null() {
            // SAFETY: the atomic adds 1 to the 4 bytes of the `stats`
            // value.
            unsafe { AtomicU32::from_ptr(val.cast()) }.fetch_add(1, Relaxed);
        }
        2
    }

    pending!(xdp_flowtable_do_lookup => [LinuxSafe, XDP]);
};

/// `progs/test_xdp.c:212`, `_xdp_tx_iptunnel`, over the per-CPU array
/// `rxcnt` (256 `__u64` entries) and the hash map `vip2tnl`
/// (`MAX_IPTNL_ENTRIES` 256, the 24-byte `struct vip`: `daddr` 0, `dport`
/// 16, `family` 18, `protocol` 20, to the 40-byte `struct iptnl_info`:
/// `saddr` 0, `daddr` 16, `family` 32, `dmac` 34): the `xdp` program returns
/// `XDP_DROP` (1) where the Ethernet header passes `data_end` or `h_proto`
/// is neither `ETH_P_IP` nor `ETH_P_IPV6`. `handle_ipv4` returns `XDP_DROP`
/// where the IPv4 header passes `data_end` or `get_dport` (the TCP or UDP
/// `dest`, -1 where the header passes `data_end`, 0 for another protocol)
/// answers -1, fills the zeroed `vip` (`protocol`, `AF_INET`, `daddr`,
/// `dport`), keeps `bpf_ntohs(iph->tot_len)`, returns `XDP_PASS` (2) where
/// the lookup answers null or a tunnel of another family, returns
/// `XDP_DROP` where `bpf_xdp_adjust_head(xdp, 0 - (int)sizeof(struct
/// iphdr))` (-20) fails or where the new Ethernet header, the old one at 20
/// or the new IPv4 header at 14 of the packet the helper leaves passes
/// `data_end`, writes the Ethernet header (`set_ethhdr`: `h_source` from the
/// old `h_dest`, `h_dest` from `tnl->dmac`, `h_proto`) and the outer IPv4
/// header (`version` 4, `ihl` 5, `frag_off` 0, `IPPROTO_IPIP` 4, `check` 0,
/// `tos` 0, `tot_len` `bpf_htons(payload_len + 20)`, the tunnel addresses,
/// `ttl` 8), folds the ten 16-bit words of the header into `check`, adds 1
/// to `rxcnt` at the protocol (`count_tx`) and returns `XDP_TX` (3);
/// `handle_ipv6` does the same for v6-in-v6 (`AF_INET6`, the 16-byte
/// `daddr`, the raw `payload_len`, `bpf_xdp_adjust_head` by -40, the old
/// Ethernet header at 40, `version` 6, `priority` 0, zero `flow_lbl`,
/// `payload_len` `bpf_htons(bpf_ntohs(payload_len) + 40)`, `IPPROTO_IPV6`
/// 41, `hop_limit` 8, the 16-byte tunnel addresses). `prog_tests/xdp.c`,
/// `prog_tests/xdp_attach.c` and `prog_tests/xdp_bpf2bpf.c`
/// (`ASSERT_OK_PTR(pkt_skel, "test_xdp__open_and_load")`) load the object:
/// the kernel loads the program.
const _: () = {
    static RXCNT: BpfMap = BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 256, 0);
    static VIP2TNL: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 24, 40, 256, 0);

    #[inline(always)]
    fn count_tx(rxcnt: &'static BpfMap, protocol: u32) {
        let rxcnt_count =
            bpf_map_lookup_elem(rxcnt, ptr::from_ref(&protocol).cast());
        if !rxcnt_count.is_null() {
            store64(rxcnt_count, 0, load64(rxcnt_count, 0).wrapping_add(1));
        }
    }

    #[inline(always)]
    fn get_dport(
        trans_data: *const u8,
        data_end: *const u8,
        protocol: u64,
    ) -> i32 {
        match protocol {
            6 => {
                if trans_data.wrapping_add(20) > data_end {
                    return -1;
                }
                low32(load16(trans_data, 2)).cast_signed()
            }
            17 => {
                if trans_data.wrapping_add(8) > data_end {
                    return -1;
                }
                low32(load16(trans_data, 2)).cast_signed()
            }
            _ => 0,
        }
    }

    #[inline(always)]
    fn set_ethhdr(
        new_eth: *mut u8,
        old_eth: *const u8,
        tnl: *const u8,
        h_proto: u16,
    ) {
        for i in 0..6_isize {
            store8(new_eth, 6 + i, load8(old_eth, i));
        }
        for i in 0..6_isize {
            store8(new_eth, i, load8(tnl, 34 + i));
        }
        store16(new_eth, 12, u64::from(h_proto));
    }

    #[inline(always)]
    fn handle_ipv4(
        xdp: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        pulled: &mut [u8],
        rxcnt: &'static BpfMap,
        vip2tnl: &'static BpfMap,
    ) -> u64 {
        let xdp = xdp.cast::<u8>();
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let iph = range.start.wrapping_add(14);
        let mut vip = [0_u8; 24];
        let mut csum: u32 = 0;
        if iph.wrapping_add(20) > data_end {
            return 1;
        }
        let dport = get_dport(iph.wrapping_add(20), data_end, load8(iph, 9));
        if dport == -1 {
            return 1;
        }
        let v = vip.as_mut_ptr();
        store8(v, 20, load8(iph, 9));
        store16(v, 18, 2);
        store32(v, 0, load32(iph, 16));
        store16(v, 16, u64::from(dport.cast_unsigned()));
        let payload_len = low16(load16(iph, 2)).swap_bytes();
        let tnl = bpf_map_lookup_elem(vip2tnl, vip.as_ptr());
        if tnl.is_null() || load16(tnl, 32) != 2 {
            return 2;
        }
        if bpf_xdp_adjust_head(xdp, (-20_i64).cast_unsigned()).cast_signed()
            != 0
        {
            return 1;
        }
        let range = pulled.as_mut_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let new_eth = data;
        let iph = data.wrapping_add(14);
        let old_eth = data.wrapping_add(20);
        if new_eth.wrapping_add(14) > data_end
            || old_eth.wrapping_add(14) > data_end
            || iph.wrapping_add(20) > data_end
        {
            return 1;
        }
        set_ethhdr(new_eth, old_eth, tnl, 0x0800_u16.to_be());
        store8(iph, 0, (load8(iph, 0) & 0x0f) | (4 << 4));
        store8(iph, 0, (load8(iph, 0) & 0xf0) | (20 >> 2));
        store16(iph, 6, 0);
        store8(iph, 9, 4);
        store16(iph, 10, 0);
        store8(iph, 1, 0);
        store16(iph, 2, u64::from(payload_len.wrapping_add(20).to_be()));
        store32(iph, 16, load32(tnl, 16));
        store32(iph, 12, load32(tnl, 0));
        store8(iph, 8, 8);
        for i in 0..10_isize {
            csum = csum.wrapping_add(low32(load16(iph, 2 * i)));
        }
        store16(
            iph,
            10,
            u64::from(!low16(u64::from((csum & 0xffff) + (csum >> 16)))),
        );
        count_tx(rxcnt, low32(load8(v, 20)));
        3
    }

    #[inline(always)]
    fn handle_ipv6(
        xdp: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        pulled: &mut [u8],
        rxcnt: &'static BpfMap,
        vip2tnl: &'static BpfMap,
    ) -> u64 {
        let xdp = xdp.cast::<u8>();
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let ip6h = range.start.wrapping_add(14);
        let mut vip = [0_u8; 24];
        if ip6h.wrapping_add(40) > data_end {
            return 1;
        }
        let dport = get_dport(ip6h.wrapping_add(40), data_end, load8(ip6h, 6));
        if dport == -1 {
            return 1;
        }
        let v = vip.as_mut_ptr();
        store8(v, 20, load8(ip6h, 6));
        store16(v, 18, 10);
        for i in 0..4_isize {
            store32(v, 4 * i, load32(ip6h, 24 + 4 * i));
        }
        store16(v, 16, u64::from(dport.cast_unsigned()));
        let payload_len = low16(load16(ip6h, 4));
        let tnl = bpf_map_lookup_elem(vip2tnl, vip.as_ptr());
        if tnl.is_null() || load16(tnl, 32) != 10 {
            return 2;
        }
        if bpf_xdp_adjust_head(xdp, (-40_i64).cast_unsigned()).cast_signed()
            != 0
        {
            return 1;
        }
        let range = pulled.as_mut_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let new_eth = data;
        let ip6h = data.wrapping_add(14);
        let old_eth = data.wrapping_add(40);
        if new_eth.wrapping_add(14) > data_end
            || old_eth.wrapping_add(14) > data_end
            || ip6h.wrapping_add(40) > data_end
        {
            return 1;
        }
        set_ethhdr(new_eth, old_eth, tnl, 0x86DD_u16.to_be());
        store8(ip6h, 0, (load8(ip6h, 0) & 0x0f) | (6 << 4));
        store8(ip6h, 0, load8(ip6h, 0) & 0xf0);
        store8(ip6h, 1, 0);
        store8(ip6h, 2, 0);
        store8(ip6h, 3, 0);
        store16(
            ip6h,
            4,
            u64::from(payload_len.swap_bytes().wrapping_add(40).to_be()),
        );
        store8(ip6h, 6, 41);
        store8(ip6h, 7, 8);
        for i in 0..4_isize {
            store32(ip6h, 8 + 4 * i, load32(tnl, 4 * i));
            store32(ip6h, 24 + 4 * i, load32(tnl, 16 + 4 * i));
        }
        count_tx(rxcnt, low32(load8(v, 20)));
        3
    }

    #[inline(never)]
    fn _xdp_tx_iptunnel(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        pulled: &mut [u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let eth = range.start;
        if eth.wrapping_add(14) > range.end {
            return 1;
        }
        let h_proto = load16(eth, 12);
        if h_proto == u64::from(0x0800_u16.to_be()) {
            handle_ipv4(context.cast(), packet, pulled, &RXCNT, &VIP2TNL)
        } else if h_proto == u64::from(0x86DD_u16.to_be()) {
            handle_ipv6(context.cast(), packet, pulled, &RXCNT, &VIP2TNL)
        } else {
            1
        }
    }

    pending!(_xdp_tx_iptunnel => [LinuxSafe, XDP]);
};

/// `progs/xdp_hw_metadata.c:28`, `rx`, over the XSK map `xsk` (256 entries)
/// and the `.bss` counters `pkts_skip`, `pkts_fail` and `pkts_redir`: the
/// `xdp.frags` program steps the Ethernet header 4 bytes (`sizeof(struct
/// vlan_hdr)`) past an `ETH_P_8021AD` (0x88A8) or `ETH_P_8021Q` (0x8100)
/// tag and 4 more past an inner `ETH_P_8021Q` tag, each step taken where the
/// 14-byte header ends before `data_end`; it adds 1 to `pkts_skip` with the
/// plain atomic and returns `XDP_PASS` (2) unless the frame holds a UDP
/// datagram (an IPv4 or IPv6 header ending before `data_end` with protocol
/// `IPPROTO_UDP`, then an 8-byte UDP header within `data_end`) to the port
/// `bpf_htons(9091)`; it adds 1 to `pkts_fail` and returns `XDP_PASS` where
/// `bpf_xdp_adjust_meta(ctx, -(int)sizeof(struct xdp_meta))` (-32) fails and
/// where the 32 bytes of `struct xdp_meta` (`rx_timestamp` and
/// `rx_timestamp_err` 0, `xdp_timestamp` 8, `rx_hash` 16, `rx_hash_type` and
/// `rx_hash_err` 20, `rx_vlan_proto` 24, `rx_vlan_tci` 26 and
/// `rx_vlan_tag_err` 24, `hint_valid` 28) at the new `data_meta` pass
/// `data`; it zeroes `hint_valid`, stores `bpf_ktime_get_tai_ns()` into
/// `xdp_timestamp`, calls the three metadata kfuncs on the fields, storing
/// each error into its union field or setting `XDP_META_FIELD_TS` (1),
/// `XDP_META_FIELD_RSS` (2) or `XDP_META_FIELD_VLAN_TAG` (4) in
/// `hint_valid`, adds 1 to `pkts_redir` and returns `bpf_redirect_map(&xsk,
/// ctx->rx_queue_index, XDP_PASS)` (`rx_queue_index` 16). The tool
/// `xdp_hw_metadata.c` loads the object with `BPF_F_XDP_DEV_BOUND_ONLY` and
/// states `error(1, -ret, "xdp_hw_metadata__load")` where the load fails:
/// the kernel loads the program.
const _: () = {
    static XSK: BpfMap = BpfMap::new(BPF_MAP_TYPE_XSKMAP, 4, 4, 256, 0);

    #[inline(never)]
    fn rx(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        buffer: &mut [u8],
        meta: usize,
        pkts_skip: &AtomicU64,
        pkts_fail: &AtomicU64,
        pkts_redir: &AtomicU64,
    ) -> u64 {
        let xsk = &raw const XSK;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let mut eth = range.start;
        let mut udp: *const u8 = ptr::null();
        if eth.wrapping_add(14) < data_end
            && (load16(eth, 12) == u64::from(0x88A8_u16.to_be())
                || load16(eth, 12) == u64::from(0x8100_u16.to_be()))
        {
            eth = eth.wrapping_add(4);
        }
        if eth.wrapping_add(14) < data_end
            && load16(eth, 12) == u64::from(0x8100_u16.to_be())
        {
            eth = eth.wrapping_add(4);
        }
        if eth.wrapping_add(14) < data_end {
            if load16(eth, 12) == u64::from(0x0800_u16.to_be()) {
                let iph = eth.wrapping_add(14);
                if iph.wrapping_add(20) < data_end && load8(iph, 9) == 17 {
                    udp = iph.wrapping_add(20);
                }
            }
            if load16(eth, 12) == u64::from(0x86DD_u16.to_be()) {
                let ip6h = eth.wrapping_add(14);
                if ip6h.wrapping_add(40) < data_end && load8(ip6h, 6) == 17 {
                    udp = ip6h.wrapping_add(40);
                }
            }
            if !udp.is_null() && udp.wrapping_add(8) > data_end {
                udp = ptr::null();
            }
        }
        if udp.is_null() {
            pkts_skip.fetch_add(1, Relaxed);
            return 2;
        }
        if load16(udp, 2) != u64::from(9091_u16.to_be()) {
            pkts_skip.fetch_add(1, Relaxed);
            return 2;
        }
        if bpf_xdp_adjust_meta(ctx, (-32_i64).cast_unsigned()).cast_signed()
            != 0
        {
            pkts_fail.fetch_add(1, Relaxed);
            return 2;
        }
        let meta = meta.min(buffer.len());
        let range = buffer.as_mut_ptr_range();
        let data_meta = range.start;
        let data = data_meta.wrapping_add(meta);
        if data_meta.wrapping_add(32) > data {
            pkts_fail.fetch_add(1, Relaxed);
            return 2;
        }
        let meta = data_meta;
        store32(meta, 28, 0);
        store64(meta, 8, bpf_ktime_get_tai_ns());
        let err = low32(bpf_xdp_metadata_rx_timestamp(ctx, meta.cast()))
            .cast_signed();
        if err != 0 {
            store32(meta, 0, u64::from(err.cast_unsigned()));
        } else {
            store32(meta, 28, load32(meta, 28) | 1);
        }
        let err = low32(bpf_xdp_metadata_rx_hash(
            ctx,
            meta.wrapping_add(16).cast(),
            meta.wrapping_add(20).cast(),
        ))
        .cast_signed();
        if err != 0 {
            store32(meta, 20, u64::from(err.cast_unsigned()));
        } else {
            store32(meta, 28, load32(meta, 28) | 2);
        }
        let err = low32(bpf_xdp_metadata_rx_vlan_tag(
            ctx,
            meta.wrapping_add(24).cast(),
            meta.wrapping_add(26).cast(),
        ))
        .cast_signed();
        if err != 0 {
            store32(meta, 24, u64::from(err.cast_unsigned()));
        } else {
            store32(meta, 28, load32(meta, 28) | 4);
        }
        pkts_redir.fetch_add(1, Relaxed);
        bpf_redirect_map(xsk, load32(ctx, 16), 2)
    }

    pending!(rx => [LinuxSafe, XDP]);
};

/// `progs/test_xdp_loop.c:209`, `_xdp_tx_iptunnel`, the program of
/// `progs/test_xdp.c` with the checksum loop of `handle_ipv4` kept rolled
/// (`__pragma_loop_no_unroll`), over the per-CPU array `rxcnt` (256 `__u64`
/// entries) and the hash map `vip2tnl` (`MAX_IPTNL_ENTRIES` 256, the 24-byte
/// `struct vip`: `daddr` 0, `dport` 16, `family` 18, `protocol` 20, to the
/// 40-byte `struct iptnl_info`: `saddr` 0, `daddr` 16, `family` 32, `dmac`
/// 34): the `xdp` program returns `XDP_DROP` (1) where the Ethernet header
/// passes `data_end` or `h_proto` is neither `ETH_P_IP` nor `ETH_P_IPV6`;
/// `handle_ipv4` and `handle_ipv6` (`progs/test_xdp_loop.c:75` and `:148`)
/// encapsulate v4-in-v4 and v6-in-v6 behind `bpf_xdp_adjust_head` by -20 and
/// -40, the ten 16-bit words of the outer IPv4 header summed one per step of
/// the loop `for (i = 0; i < sizeof(*iph) >> 1; i++) csum += *next_iph++;`,
/// and return `XDP_TX` (3). `prog_tests/bpf_verif_scale.c`
/// (`test_verif_scale_xdp_loop`) states `ASSERT_OK(err, "expect_success")`
/// on `bpf_object__load` of `test_xdp_loop.bpf.o` as `BPF_PROG_TYPE_XDP`:
/// the kernel loads the program.
const _: () = {
    static RXCNT: BpfMap = BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 256, 0);
    static VIP2TNL: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 24, 40, 256, 0);

    #[inline(always)]
    fn count_tx(rxcnt: &'static BpfMap, protocol: u32) {
        let rxcnt_count =
            bpf_map_lookup_elem(rxcnt, ptr::from_ref(&protocol).cast());
        if !rxcnt_count.is_null() {
            store64(rxcnt_count, 0, load64(rxcnt_count, 0).wrapping_add(1));
        }
    }

    #[inline(always)]
    fn get_dport(
        trans_data: *const u8,
        data_end: *const u8,
        protocol: u64,
    ) -> i32 {
        match protocol {
            6 => {
                if trans_data.wrapping_add(20) > data_end {
                    return -1;
                }
                low32(load16(trans_data, 2)).cast_signed()
            }
            17 => {
                if trans_data.wrapping_add(8) > data_end {
                    return -1;
                }
                low32(load16(trans_data, 2)).cast_signed()
            }
            _ => 0,
        }
    }

    #[inline(always)]
    fn set_ethhdr(
        new_eth: *mut u8,
        old_eth: *const u8,
        tnl: *const u8,
        h_proto: u16,
    ) {
        for i in 0..6_isize {
            store8(new_eth, 6 + i, load8(old_eth, i));
        }
        for i in 0..6_isize {
            store8(new_eth, i, load8(tnl, 34 + i));
        }
        store16(new_eth, 12, u64::from(h_proto));
    }

    #[inline(always)]
    fn handle_ipv4(
        xdp: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        pulled: &mut [u8],
        rxcnt: &'static BpfMap,
        vip2tnl: &'static BpfMap,
    ) -> u64 {
        let xdp = xdp.cast::<u8>();
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let iph = range.start.wrapping_add(14);
        let mut vip = [0_u8; 24];
        let mut csum: u32 = 0;
        if iph.wrapping_add(20) > data_end {
            return 1;
        }
        let dport = get_dport(iph.wrapping_add(20), data_end, load8(iph, 9));
        if dport == -1 {
            return 1;
        }
        let v = vip.as_mut_ptr();
        store8(v, 20, load8(iph, 9));
        store16(v, 18, 2);
        store32(v, 0, load32(iph, 16));
        store16(v, 16, u64::from(dport.cast_unsigned()));
        let payload_len = low16(load16(iph, 2)).swap_bytes();
        let tnl = bpf_map_lookup_elem(vip2tnl, vip.as_ptr());
        if tnl.is_null() || load16(tnl, 32) != 2 {
            return 2;
        }
        if bpf_xdp_adjust_head(xdp, (-20_i64).cast_unsigned()).cast_signed()
            != 0
        {
            return 1;
        }
        let range = pulled.as_mut_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let new_eth = data;
        let iph = data.wrapping_add(14);
        let old_eth = data.wrapping_add(20);
        if new_eth.wrapping_add(14) > data_end
            || old_eth.wrapping_add(14) > data_end
            || iph.wrapping_add(20) > data_end
        {
            return 1;
        }
        set_ethhdr(new_eth, old_eth, tnl, 0x0800_u16.to_be());
        store8(iph, 0, (load8(iph, 0) & 0x0f) | (4 << 4));
        store8(iph, 0, (load8(iph, 0) & 0xf0) | (20 >> 2));
        store16(iph, 6, 0);
        store8(iph, 9, 4);
        store16(iph, 10, 0);
        store8(iph, 1, 0);
        store16(iph, 2, u64::from(payload_len.wrapping_add(20).to_be()));
        store32(iph, 16, load32(tnl, 16));
        store32(iph, 12, load32(tnl, 0));
        store8(iph, 8, 8);
        for i in 0..10_isize {
            csum = csum.wrapping_add(low32(load16(iph, 2 * i)));
        }
        store16(
            iph,
            10,
            u64::from(!low16(u64::from((csum & 0xffff) + (csum >> 16)))),
        );
        count_tx(rxcnt, low32(load8(v, 20)));
        3
    }

    #[inline(always)]
    fn handle_ipv6(
        xdp: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        pulled: &mut [u8],
        rxcnt: &'static BpfMap,
        vip2tnl: &'static BpfMap,
    ) -> u64 {
        let xdp = xdp.cast::<u8>();
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let ip6h = range.start.wrapping_add(14);
        let mut vip = [0_u8; 24];
        if ip6h.wrapping_add(40) > data_end {
            return 1;
        }
        let dport = get_dport(ip6h.wrapping_add(40), data_end, load8(ip6h, 6));
        if dport == -1 {
            return 1;
        }
        let v = vip.as_mut_ptr();
        store8(v, 20, load8(ip6h, 6));
        store16(v, 18, 10);
        for i in 0..4_isize {
            store32(v, 4 * i, load32(ip6h, 24 + 4 * i));
        }
        store16(v, 16, u64::from(dport.cast_unsigned()));
        let payload_len = low16(load16(ip6h, 4));
        let tnl = bpf_map_lookup_elem(vip2tnl, vip.as_ptr());
        if tnl.is_null() || load16(tnl, 32) != 10 {
            return 2;
        }
        if bpf_xdp_adjust_head(xdp, (-40_i64).cast_unsigned()).cast_signed()
            != 0
        {
            return 1;
        }
        let range = pulled.as_mut_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let new_eth = data;
        let ip6h = data.wrapping_add(14);
        let old_eth = data.wrapping_add(40);
        if new_eth.wrapping_add(14) > data_end
            || old_eth.wrapping_add(14) > data_end
            || ip6h.wrapping_add(40) > data_end
        {
            return 1;
        }
        set_ethhdr(new_eth, old_eth, tnl, 0x86DD_u16.to_be());
        store8(ip6h, 0, (load8(ip6h, 0) & 0x0f) | (6 << 4));
        store8(ip6h, 0, load8(ip6h, 0) & 0xf0);
        store8(ip6h, 1, 0);
        store8(ip6h, 2, 0);
        store8(ip6h, 3, 0);
        store16(
            ip6h,
            4,
            u64::from(payload_len.swap_bytes().wrapping_add(40).to_be()),
        );
        store8(ip6h, 6, 41);
        store8(ip6h, 7, 8);
        for i in 0..4_isize {
            store32(ip6h, 8 + 4 * i, load32(tnl, 4 * i));
            store32(ip6h, 24 + 4 * i, load32(tnl, 16 + 4 * i));
        }
        count_tx(rxcnt, low32(load8(v, 20)));
        3
    }

    #[inline(never)]
    fn _xdp_tx_iptunnel(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        pulled: &mut [u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let eth = range.start;
        if eth.wrapping_add(14) > range.end {
            return 1;
        }
        let h_proto = load16(eth, 12);
        if h_proto == u64::from(0x0800_u16.to_be()) {
            handle_ipv4(context.cast(), packet, pulled, &RXCNT, &VIP2TNL)
        } else if h_proto == u64::from(0x86DD_u16.to_be()) {
            handle_ipv6(context.cast(), packet, pulled, &RXCNT, &VIP2TNL)
        } else {
            1
        }
    }

    pending!(_xdp_tx_iptunnel => [LinuxSafe, XDP]);
};

/// `progs/test_lwt_ip_encap.c:14` to `:147`, `bpf_lwt_encap_gre`,
/// `bpf_lwt_encap_gre6`, `bpf_lwt_encap_vxlan` and `bpf_lwt_encap_vxlan6`:
/// each program zeroes a local `struct encap_hdr` and fills it, then returns
/// `BPF_DROP` (2) where `bpf_lwt_push_encap(skb, BPF_LWT_ENCAP_IP, &hdr,
/// sizeof(hdr))` (`BPF_LWT_ENCAP_IP` 2) fails and `BPF_LWT_REROUTE` (128)
/// otherwise. The 24-byte GRE header holds an IPv4 header (`ihl` 5,
/// `version` 4, `ttl` 0x40, `protocol` 47, `saddr` 0x640110ac, `daddr`
/// 0x641010ac, `tot_len` `bpf_htons(skb->len + 24)`) and the GRE `protocol`
/// at 22 from `skb->protocol` (16); the 44-byte GRE6 header an IPv6 header
/// (`version` 6, `payload_len` `bpf_htons(skb->len + 4)`, `nexthdr` 47,
/// `hop_limit` 0x40, `saddr` `fb01::1`, `daddr` `fb10::1`) and the GRE
/// `protocol` at 42; the packed 50-byte VXLAN header an IPv4 header
/// (`protocol` 17, `tot_len` `bpf_htons(skb->len + 50)`, `saddr`
/// 0x640510ac, `daddr` 0x641110ac), a UDP header at 20 (`source` and `dest`
/// `bpf_htons(4789)`, `len` `bpf_htons(skb->len + 30)`), a VXLAN header at
/// 28 (`vx_flags` `bpf_htonl(0x08000000)`, `vx_vni` `bpf_htonl(1 << 8)`) and
/// an Ethernet header at 36 (`h_dest` the `.rodata` `bcast`, `h_source` the
/// `.rodata` `srcmac`, `h_proto` `bpf_htons(ETH_P_IP)`); the packed 70-byte
/// VXLAN6 header the same over an IPv6 header (`nexthdr` 17, `payload_len`
/// `bpf_htons(skb->len + 30)`, `saddr` `fb05::1`, `daddr` `fb11::1`), the UDP
/// header at 40, the VXLAN header at 48 and the Ethernet header at 56 with
/// `bpf_htons(ETH_P_IPV6)`. `prog_tests/lwt_ip_encap.c` states `SYS(out, "ip
/// -n %s route add %s encap bpf xmit obj %s sec %s dev veth1 %s", ...)` and
/// the `encap bpf in` routes for the sections `encap_gre` and `encap_gre6`
/// (`lwt_xmit` and `lwt_in`), and the `encap bpf xmit` routes for
/// `encap_vxlan` and `encap_vxlan6`, each route ending the test where the
/// load fails: the kernel loads the four programs.
const _: () = {
    const BCAST: [u8; 6] = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    const SRCMAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

    #[inline(never)]
    fn bpf_lwt_encap_gre(context: &SkBuff<BPF_PROG_TYPE_LWT_XMIT>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut hdr = [0_u8; 24];
        let h = hdr.as_mut_ptr();
        store8(h, 0, (load8(h, 0) & 0xf0) | 5);
        store8(h, 0, (load8(h, 0) & 0x0f) | (4 << 4));
        store8(h, 8, 0x40);
        store8(h, 9, 47);
        store32(h, 12, 0x640110ac);
        store32(h, 16, 0x641010ac);
        store16(
            h,
            2,
            u64::from(low16(load32(skb, 0).wrapping_add(24)).to_be()),
        );
        store16(h, 22, u64::from(low16(load32(skb, 16))));
        if bpf_lwt_push_encap(skb, 2, hdr.as_ptr(), 24).cast_signed() != 0 {
            return 2;
        }
        128
    }

    #[inline(never)]
    fn bpf_lwt_encap_gre6(context: &SkBuff<BPF_PROG_TYPE_LWT_XMIT>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut hdr = [0_u8; 44];
        let h = hdr.as_mut_ptr();
        store8(h, 0, (load8(h, 0) & 0x0f) | (6 << 4));
        store16(
            h,
            4,
            u64::from(low16(load32(skb, 0).wrapping_add(4)).to_be()),
        );
        store8(h, 6, 47);
        store8(h, 7, 0x40);
        store8(h, 8, 0xfb);
        store8(h, 9, 1);
        store8(h, 23, 1);
        store8(h, 24, 0xfb);
        store8(h, 25, 0x10);
        store8(h, 39, 1);
        store16(h, 42, u64::from(low16(load32(skb, 16))));
        if bpf_lwt_push_encap(skb, 2, hdr.as_ptr(), 44).cast_signed() != 0 {
            return 2;
        }
        128
    }

    #[inline(never)]
    fn bpf_lwt_encap_vxlan(context: &SkBuff<BPF_PROG_TYPE_LWT_XMIT>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut hdr = [0_u8; 50];
        let h = hdr.as_mut_ptr();
        store8(h, 0, (load8(h, 0) & 0xf0) | 5);
        store8(h, 0, (load8(h, 0) & 0x0f) | (4 << 4));
        store8(h, 8, 0x40);
        store8(h, 9, 17);
        store16(
            h,
            2,
            u64::from(low16(load32(skb, 0).wrapping_add(50)).to_be()),
        );
        store32(h, 12, 0x640510ac);
        store32(h, 16, 0x641110ac);
        store16(h, 20, u64::from(4789_u16.to_be()));
        store16(h, 22, u64::from(4789_u16.to_be()));
        store16(
            h,
            24,
            u64::from(low16(load32(skb, 0).wrapping_add(30)).to_be()),
        );
        store32(h, 28, u64::from(0x08000000_u32.to_be()));
        store32(h, 32, u64::from((1_u32 << 8).to_be()));
        for i in 0..6 {
            store8(h, 36 + i, u64::from(BCAST[i.cast_unsigned()]));
            store8(h, 42 + i, u64::from(SRCMAC[i.cast_unsigned()]));
        }
        store16(h, 48, u64::from(0x0800_u16.to_be()));
        if bpf_lwt_push_encap(skb, 2, hdr.as_ptr(), 50).cast_signed() != 0 {
            return 2;
        }
        128
    }

    #[inline(never)]
    fn bpf_lwt_encap_vxlan6(context: &SkBuff<BPF_PROG_TYPE_LWT_XMIT>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut hdr = [0_u8; 70];
        let h = hdr.as_mut_ptr();
        store8(h, 0, (load8(h, 0) & 0x0f) | (6 << 4));
        store8(h, 6, 17);
        store8(h, 7, 0x40);
        store16(
            h,
            4,
            u64::from(low16(load32(skb, 0).wrapping_add(30)).to_be()),
        );
        store8(h, 8, 0xfb);
        store8(h, 9, 0x05);
        store8(h, 23, 1);
        store8(h, 24, 0xfb);
        store8(h, 25, 0x11);
        store8(h, 39, 1);
        store16(h, 40, u64::from(4789_u16.to_be()));
        store16(h, 42, u64::from(4789_u16.to_be()));
        store16(
            h,
            44,
            u64::from(low16(load32(skb, 0).wrapping_add(30)).to_be()),
        );
        store32(h, 48, u64::from(0x08000000_u32.to_be()));
        store32(h, 52, u64::from((1_u32 << 8).to_be()));
        for i in 0..6 {
            store8(h, 56 + i, u64::from(BCAST[i.cast_unsigned()]));
            store8(h, 62 + i, u64::from(SRCMAC[i.cast_unsigned()]));
        }
        store16(h, 68, u64::from(0x86DD_u16.to_be()));
        if bpf_lwt_push_encap(skb, 2, hdr.as_ptr(), 70).cast_signed() != 0 {
            return 2;
        }
        128
    }

    pending!(
        bpf_lwt_encap_gre,
        bpf_lwt_encap_gre6,
        bpf_lwt_encap_vxlan,
        bpf_lwt_encap_vxlan6,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_lwt_ip_encap.c:198`, `fexit_lwt_push_ip_encap`, the
/// `fexit/bpf_lwt_push_ip_encap` program over the frozen `.rodata` `const
/// volatile int tgt_ip_version` and the `.bss` globals `transport_hdr`,
/// `network_hdr` and `fexit_triggered`: its context holds `skb`, `hdr`,
/// `len`, `ingress` and the `int retval` (32); it returns 0 where `retval`
/// is nonzero or `fexit_triggered` holds true, reads `iph` as `skb->head +
/// skb->network_header` (`head` 200, `network_header` 184 of `struct
/// sk_buff`), returns 0 where `iph->version` differs from `tgt_ip_version`,
/// and for an IPv4 header of protocol 17 (9) or an IPv6 header of `nexthdr`
/// 17 (6) sets `fexit_triggered` and copies `skb->transport_header` (182)
/// and `skb->network_header` into the globals; it returns 0.
/// `prog_tests/lwt_ip_encap.c` turns its autoload on, sets
/// `skel->rodata->tgt_ip_version = ipv4_encap ? 4 : 6` and states
/// `ASSERT_OK(err, "test_lwt_ip_encap__load")` in
/// `test_lwt_ip_encap_vxlan_ipv4` and `test_lwt_ip_encap_vxlan_ipv6`: the
/// kernel loads the program under both settings, one row each.
const _: () = {
    #[inline(always)]
    fn probe<T>(pointer: *const T, off: usize, size: u32) -> u64 {
        let mut word = 0_u64;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut word).cast(),
            u64::from(size),
            field_of(pointer, off),
        );
        word
    }

    #[inline(always)]
    fn fexit_lwt_push_ip_encap(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        tgt_ip_version: i32,
        transport_hdr: &mut u16,
        network_hdr: &mut u16,
        fexit_triggered: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let skb = ptr::with_exposed_provenance::<kernel::SkBuff>(offset(
            load64(ctx, 0),
        ));
        let retval = low32(load64(ctx, 32)).cast_signed();
        if retval != 0 || *fexit_triggered {
            return 0;
        }
        let head = probe(skb, field!(SkBuff, head), 8);
        let iph = ptr::with_exposed_provenance::<u8>(offset(
            head.wrapping_add(probe(skb, field!(SkBuff, network_header), 2)),
        ));
        let version = (probe(iph, 0, 1) >> 4) & 0xf;
        if version != u64::from(tgt_ip_version.cast_unsigned()) {
            return 0;
        }
        if (version == 4 && probe(iph, 9, 1) == 17)
            || (version == 6 && probe(iph, 6, 1) == 17)
        {
            *fexit_triggered = true;
            *transport_hdr =
                low16(probe(skb, field!(SkBuff, transport_header), 2));
            *network_hdr = low16(probe(skb, field!(SkBuff, network_header), 2));
        }
        0
    }

    #[inline(never)]
    fn lwt_ip_encap_vxlan_ipv4(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        transport_hdr: &mut u16,
        network_hdr: &mut u16,
        fexit_triggered: &mut bool,
    ) -> u64 {
        fexit_lwt_push_ip_encap(
            context,
            4,
            transport_hdr,
            network_hdr,
            fexit_triggered,
        )
    }

    #[inline(never)]
    fn lwt_ip_encap_vxlan_ipv6(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        transport_hdr: &mut u16,
        network_hdr: &mut u16,
        fexit_triggered: &mut bool,
    ) -> u64 {
        fexit_lwt_push_ip_encap(
            context,
            6,
            transport_hdr,
            network_hdr,
            fexit_triggered,
        )
    }

    pending!(
        lwt_ip_encap_vxlan_ipv4,
        lwt_ip_encap_vxlan_ipv6,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_xdp_dynptr.c:231`, `_xdp_tx_iptunnel`, over the per-CPU array
/// `rxcnt` (256 `__u64` entries) and the hash map `vip2tnl` (the 24-byte
/// `struct vip` to the 40-byte `struct iptnl_info`, as in
/// `progs/test_xdp.c`): the `xdp` program reads the Ethernet header through
/// `bpf_dynptr_slice` of the xdp dynptr `ptr` into the zeroed 14-byte
/// `buffer`, returns `XDP_DROP` (1) where the slice answers null or
/// `h_proto` is neither `ETH_P_IP` nor `ETH_P_IPV6`. `handle_ipv4` slices
/// the IPv4 header at 14 into the zeroed 28-byte `iph_buffer_udp` where
/// `ethhdr_sz + iphdr_sz + tcphdr_sz` (54) passes `xdp->data_end -
/// xdp->data` and into the 40-byte `iph_buffer_tcp` otherwise, returns
/// `XDP_DROP` for a null slice, reads `get_dport` (the TCP or UDP `dest` at
/// 22, 0 for another protocol), fills the zeroed `vip`, returns `XDP_PASS`
/// (2) where the lookup answers null or a tunnel of another family, returns
/// `XDP_DROP` where `bpf_xdp_adjust_head(xdp, 0 - (int)iphdr_sz)` fails,
/// initializes `new_xdp_ptr` over the moved packet, takes the read-write
/// slice of 48 bytes (`eth_buffer`), returns `XDP_DROP` for a null slice,
/// writes the Ethernet header (`set_ethhdr`, the old `h_dest` at 34), writes
/// `eth_buffer` back through `bpf_dynptr_write` where the slice answers the
/// buffer, writes the outer IPv4 header at 14, folds its ten 16-bit words
/// into `check`, counts the protocol and returns `XDP_TX` (3);
/// `handle_ipv6` does the same over the 48-byte or 60-byte IPv6 slices, the
/// 68-byte `eth_buffer`, the old Ethernet header at 54 and the IPv6 fields.
/// `prog_tests/xdp_attach.c` (`test_xdp_attach("./test_xdp_dynptr.bpf.o")`)
/// states `CHECK(err, "load_ok", "initial load failed")` on
/// `bpf_prog_test_load`: the kernel loads the program.
const _: () = {
    static RXCNT: BpfMap = BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 256, 0);
    static VIP2TNL: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 24, 40, 256, 0);

    #[inline(always)]
    fn count_tx(rxcnt: &'static BpfMap, protocol: u32) {
        let rxcnt_count =
            bpf_map_lookup_elem(rxcnt, ptr::from_ref(&protocol).cast());
        if !rxcnt_count.is_null() {
            store64(rxcnt_count, 0, load64(rxcnt_count, 0).wrapping_add(1));
        }
    }

    #[inline(always)]
    fn get_dport(trans_data: *const u8, protocol: u64) -> i32 {
        match protocol {
            6 => low32(load16(trans_data, 2)).cast_signed(),
            17 => low32(load16(trans_data, 2)).cast_signed(),
            _ => 0,
        }
    }

    #[inline(always)]
    fn set_ethhdr(
        new_eth: *mut u8,
        old_eth: *const u8,
        tnl: *const u8,
        h_proto: u16,
    ) {
        for i in 0..6_isize {
            store8(new_eth, 6 + i, load8(old_eth, i));
        }
        for i in 0..6_isize {
            store8(new_eth, i, load8(tnl, 34 + i));
        }
        store16(new_eth, 12, u64::from(h_proto));
    }

    #[inline(always)]
    fn handle_ipv4(
        xdp: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        xdp_ptr: *const u8,
        rxcnt: &'static BpfMap,
        vip2tnl: &'static BpfMap,
    ) -> u64 {
        let xdp = xdp.cast::<u8>();
        let mut eth_buffer = [0_u8; 48];
        let mut iph_buffer_tcp = [0_u8; 40];
        let mut iph_buffer_udp = [0_u8; 28];
        let mut new_xdp_ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut vip = [0_u8; 24];
        let mut csum: u32 = 0;
        let iph = if 14 + 20 + 20 > packet.len() {
            bpf_dynptr_slice(xdp_ptr, 14, iph_buffer_udp.as_mut_ptr(), 28)
        } else {
            bpf_dynptr_slice(xdp_ptr, 14, iph_buffer_tcp.as_mut_ptr(), 40)
        };
        if iph.is_null() {
            return 1;
        }
        let dport = get_dport(iph.wrapping_add(20), load8(iph, 9));
        if dport == -1 {
            return 1;
        }
        let v = vip.as_mut_ptr();
        store8(v, 20, load8(iph, 9));
        store16(v, 18, 2);
        store32(v, 0, load32(iph, 16));
        store16(v, 16, u64::from(dport.cast_unsigned()));
        let payload_len = low16(load16(iph, 2)).swap_bytes();
        let tnl = bpf_map_lookup_elem(vip2tnl, v);
        if tnl.is_null() || load16(tnl, 32) != 2 {
            return 2;
        }
        if bpf_xdp_adjust_head(xdp, i64::from(0 - 20).cast_unsigned())
            .cast_signed()
            != 0
        {
            return 1;
        }
        bpf_dynptr_from_xdp(xdp, 0, new_xdp_ptr.as_mut_ptr().cast());
        let eb = eth_buffer.as_mut_ptr();
        let new_eth =
            bpf_dynptr_slice_rdwr(new_xdp_ptr.as_ptr().cast(), 0, eb, 48);
        if new_eth.is_null() {
            return 1;
        }
        let iph = new_eth.wrapping_add(14);
        let old_eth = iph.wrapping_add(20);
        set_ethhdr(new_eth, old_eth, tnl, 0x0800_u16.to_be());
        if new_eth == eb {
            bpf_dynptr_write(new_xdp_ptr.as_ptr().cast(), 0, eb, 48, 0);
        }
        store8(iph, 0, (load8(iph, 0) & 0x0f) | (4 << 4));
        store8(iph, 0, (load8(iph, 0) & 0xf0) | (20 >> 2));
        store16(iph, 6, 0);
        store8(iph, 9, 4);
        store16(iph, 10, 0);
        store8(iph, 1, 0);
        store16(iph, 2, u64::from(payload_len.wrapping_add(20).to_be()));
        store32(iph, 16, load32(tnl, 16));
        store32(iph, 12, load32(tnl, 0));
        store8(iph, 8, 8);
        for i in 0..10_isize {
            csum = csum.wrapping_add(low32(load16(iph, 2 * i)));
        }
        store16(
            iph,
            10,
            u64::from(!low16(u64::from((csum & 0xffff) + (csum >> 16)))),
        );
        count_tx(rxcnt, low32(load8(v, 20)));
        3
    }

    #[inline(always)]
    fn handle_ipv6(
        xdp: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        xdp_ptr: *const u8,
        rxcnt: &'static BpfMap,
        vip2tnl: &'static BpfMap,
    ) -> u64 {
        let xdp = xdp.cast::<u8>();
        let mut eth_buffer = [0_u8; 68];
        let mut ip6h_buffer_tcp = [0_u8; 60];
        let mut ip6h_buffer_udp = [0_u8; 48];
        let mut new_xdp_ptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut vip = [0_u8; 24];
        let ip6h = if 14 + 20 + 20 > packet.len() {
            bpf_dynptr_slice(xdp_ptr, 14, ip6h_buffer_udp.as_mut_ptr(), 48)
        } else {
            bpf_dynptr_slice(xdp_ptr, 14, ip6h_buffer_tcp.as_mut_ptr(), 60)
        };
        if ip6h.is_null() {
            return 1;
        }
        let dport = get_dport(ip6h.wrapping_add(40), load8(ip6h, 6));
        if dport == -1 {
            return 1;
        }
        let v = vip.as_mut_ptr();
        store8(v, 20, load8(ip6h, 6));
        store16(v, 18, 10);
        for i in 0..4_isize {
            store32(v, 4 * i, load32(ip6h, 24 + 4 * i));
        }
        store16(v, 16, u64::from(dport.cast_unsigned()));
        let payload_len = low16(load16(ip6h, 4));
        let tnl = bpf_map_lookup_elem(vip2tnl, v);
        if tnl.is_null() || load16(tnl, 32) != 10 {
            return 2;
        }
        if bpf_xdp_adjust_head(xdp, i64::from(0 - 40).cast_unsigned())
            .cast_signed()
            != 0
        {
            return 1;
        }
        bpf_dynptr_from_xdp(xdp, 0, new_xdp_ptr.as_mut_ptr().cast());
        let eb = eth_buffer.as_mut_ptr();
        let new_eth =
            bpf_dynptr_slice_rdwr(new_xdp_ptr.as_ptr().cast(), 0, eb, 68);
        if new_eth.is_null() {
            return 1;
        }
        let ip6h = new_eth.wrapping_add(14);
        let old_eth = ip6h.wrapping_add(40);
        set_ethhdr(new_eth, old_eth, tnl, 0x86DD_u16.to_be());
        if new_eth == eb {
            bpf_dynptr_write(new_xdp_ptr.as_ptr().cast(), 0, eb, 68, 0);
        }
        store8(ip6h, 0, (load8(ip6h, 0) & 0x0f) | (6 << 4));
        store8(ip6h, 0, load8(ip6h, 0) & 0xf0);
        store8(ip6h, 1, 0);
        store8(ip6h, 2, 0);
        store8(ip6h, 3, 0);
        store16(
            ip6h,
            4,
            u64::from(payload_len.swap_bytes().wrapping_add(40).to_be()),
        );
        store8(ip6h, 6, 41);
        store8(ip6h, 7, 8);
        for i in 0..4_isize {
            store32(ip6h, 8 + 4 * i, load32(tnl, 4 * i));
            store32(ip6h, 24 + 4 * i, load32(tnl, 16 + 4 * i));
        }
        count_tx(rxcnt, low32(load8(v, 20)));
        3
    }

    #[inline(never)]
    fn _xdp_tx_iptunnel(
        xdp: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let xdp = ptr::from_ref(xdp).cast::<u8>();
        let mut buffer = [0_u8; 14];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_xdp(xdp, 0, ptr.as_mut_ptr().cast());
        let eth =
            bpf_dynptr_slice(ptr.as_ptr().cast(), 0, buffer.as_mut_ptr(), 14);
        if eth.is_null() {
            return 1;
        }
        let h_proto = load16(eth, 12);
        if h_proto == u64::from(0x0800_u16.to_be()) {
            handle_ipv4(
                xdp.cast(),
                packet,
                ptr.as_ptr().cast(),
                &RXCNT,
                &VIP2TNL,
            )
        } else if h_proto == u64::from(0x86DD_u16.to_be()) {
            handle_ipv6(
                xdp.cast(),
                packet,
                ptr.as_ptr().cast(),
                &RXCNT,
                &VIP2TNL,
            )
        } else {
            1
        }
    }

    pending!(_xdp_tx_iptunnel => [LinuxSafe, XDP]);
};

/// `progs/test_seg6_loop.c:228`, `__add_egr_x`, a `lwt_seg6local` program
/// over its read-only packet: `get_srh` answers null unless the packet holds
/// the IPv6 version nibble 6, the packed 40-byte `struct ip6_t` with
/// `next_header` 43 (6) and the 8-byte `struct ip6_srh_t` (`hdrlen` 1,
/// `type` 2, `first_segment` 4, `flags` 5) of `type` 4 within `data_end`; the
/// program returns `BPF_DROP` (2) for a null header. It then hands the
/// 20-byte Egress TLV `{2, 18, 0, 0, 0xfd, 0, ..., 0x4}` to `add_tlv` at
/// `(srh->hdrlen + 1) << 3`: `add_tlv` adds `srh_off` (`srh - skb->data`)
/// to the offset, answers `-EINVAL` (-22) for a `SR6_TLV_PADDING` (4) or
/// `SR6_TLV_HMAC` (5) TLV, walks the TLVs in `is_valid_tlv_boundary` (from
/// `srh_off + 8 + 16 * (first_segment + 1)`, at most 100 steps of the rolled
/// loop over a `long i`, each loading the 2-byte `struct sr6_tlv_t` through
/// `bpf_skb_load_bytes` and stopping at the end of the header, at a padding
/// TLV, whose size and offset it keeps, or at an HMAC TLV), answers
/// `-EINVAL` where the offset lands off a TLV boundary, then grows the
/// header through `bpf_lwt_seg6_adjust_srh` by `sizeof(*itlv) + itlv->len`,
/// stores the TLV through `bpf_lwt_seg6_store_bytes`, and pads the header
/// to 8 bytes in `update_tlv_pad` (`new_pad` `8 - partial_srh_len % 8`, 9
/// for 1 and 0 for 8, a 16-byte zeroed `pad_tlv_buf` of type 4 and length
/// `new_pad - 2` stored over `new_pad` bytes); each failed step answers its
/// error and the program returns `BPF_DROP`. It stores the flag
/// `SR6_FLAG_ALERT` (`1 << 4`) at `sizeof(struct ip6_t) + offsetof(struct
/// ip6_srh_t, flags)` (45), applies `SEG6_LOCAL_ACTION_END_X` (2) to the
/// address `fc42::1` (`hi` 0xfc42000000000000, `lo` 0x1, each through
/// `bpf_cpu_to_be64`) and returns `BPF_REDIRECT` (7), or `BPF_DROP` where a
/// helper fails. `prog_tests/bpf_verif_scale.c` (`test_verif_scale_seg6_loop`)
/// states `ASSERT_OK(err, "expect_success")` on `bpf_object__load` of
/// `test_seg6_loop.bpf.o` as `BPF_PROG_TYPE_LWT_SEG6LOCAL`: the kernel loads
/// the program.
const _: () = {
    #[inline(always)]
    fn get_srh(packet: &[u8]) -> *const u8 {
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let mut cursor = range.start;
        let ipver = cursor;
        if ipver.wrapping_add(1) > data_end {
            return ptr::null();
        }
        if load8(ipver, 0) >> 4 != 6 {
            return ptr::null();
        }
        let ip = cursor;
        cursor = cursor.wrapping_add(40);
        if ip.wrapping_add(40) > data_end {
            return ptr::null();
        }
        if load8(ip, 6) != 43 {
            return ptr::null();
        }
        let srh = cursor;
        if srh.wrapping_add(8) > data_end {
            return ptr::null();
        }
        if load8(srh, 2) != 4 {
            return ptr::null();
        }
        srh
    }

    #[inline(always)]
    fn update_tlv_pad(
        skb: *const SkBuff<BPF_PROG_TYPE_LWT_SEG6LOCAL>,
        new_pad: u32,
        old_pad: u32,
        pad_off: u32,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        if new_pad != old_pad {
            let err = bpf_lwt_seg6_adjust_srh(
                skb,
                u64::from(pad_off),
                i64::from(
                    new_pad.cast_signed().wrapping_sub(old_pad.cast_signed()),
                )
                .cast_unsigned(),
            )
            .cast_signed();
            if err != 0 {
                return low32(err.cast_unsigned()).cast_signed();
            }
        }
        if new_pad > 0 {
            let mut pad_tlv_buf = [0_u8; 16];
            let pad_tlv = pad_tlv_buf.as_mut_ptr();
            store8(pad_tlv, 0, 4);
            store8(pad_tlv, 1, u64::from(new_pad.wrapping_sub(2)));
            let err = bpf_lwt_seg6_store_bytes(
                skb,
                u64::from(pad_off),
                pad_tlv,
                u64::from(new_pad),
            )
            .cast_signed();
            if err != 0 {
                return low32(err.cast_unsigned()).cast_signed();
            }
        }
        0
    }

    #[inline(always)]
    fn is_valid_tlv_boundary(
        skb: *const SkBuff<BPF_PROG_TYPE_LWT_SEG6LOCAL>,
        data: *const u8,
        srh: *const u8,
        tlv_off: &mut u32,
        pad_size: &mut u32,
        pad_off: &mut u32,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let mut offset_valid = 0;
        let srh_off = low32(address(srh).wrapping_sub(address(data)));
        let mut cur_off =
            low32(u64::from(srh_off) + 8 + 16 * (load8(srh, 4) + 1));
        *pad_off = 0;
        for _i in 0..100_i64 {
            let mut tlv = [0_u8; 2];
            if cur_off == *tlv_off {
                offset_valid = 1;
            }
            if cur_off >= srh_off.wrapping_add(low32((load8(srh, 1) + 1) << 3))
            {
                break;
            }
            let err = bpf_skb_load_bytes(
                skb,
                u64::from(cur_off),
                tlv.as_mut_ptr(),
                2,
            )
            .cast_signed();
            if err != 0 {
                return low32(err.cast_unsigned()).cast_signed();
            }
            if tlv[0] == 4 {
                *pad_size = u32::from(tlv[1]) + 2;
                *pad_off = cur_off;
                if *tlv_off == srh_off {
                    *tlv_off = cur_off;
                    offset_valid = 1;
                }
                break;
            } else if tlv[0] == 5 {
                break;
            }
            cur_off = cur_off.wrapping_add(2 + u32::from(tlv[1]));
        }
        if *pad_off == 0 {
            *pad_off = cur_off;
        }
        if *tlv_off == u32::MAX {
            *tlv_off = cur_off;
        } else if offset_valid == 0 {
            return -22;
        }
        0
    }

    #[inline(always)]
    fn add_tlv(
        skb: *const SkBuff<BPF_PROG_TYPE_LWT_SEG6LOCAL>,
        data: *const u8,
        srh: *const u8,
        mut tlv_off: u32,
        itlv: *const u8,
        tlv_size: u8,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let srh_off = low32(address(srh).wrapping_sub(address(data)));
        let mut pad_off = 0_u32;
        let mut pad_size = 0_u32;
        if tlv_off != u32::MAX {
            tlv_off = tlv_off.wrapping_add(srh_off);
        }
        if load8(itlv, 0) == 4 || load8(itlv, 0) == 5 {
            return -22;
        }
        let err = is_valid_tlv_boundary(
            skb.cast(),
            data,
            srh,
            &mut tlv_off,
            &mut pad_size,
            &mut pad_off,
        );
        if err != 0 {
            return err;
        }
        let err = bpf_lwt_seg6_adjust_srh(
            skb,
            u64::from(tlv_off),
            i64::from(low32(2 + load8(itlv, 1)).cast_signed()).cast_unsigned(),
        )
        .cast_signed();
        if err != 0 {
            return low32(err.cast_unsigned()).cast_signed();
        }
        let err = bpf_lwt_seg6_store_bytes(
            skb,
            u64::from(tlv_off),
            itlv,
            u64::from(u32::from(tlv_size)),
        )
        .cast_signed();
        if err != 0 {
            return low32(err.cast_unsigned()).cast_signed();
        }
        pad_off = pad_off.wrapping_add(low32(2 + load8(itlv, 1)));
        let partial_srh_len = pad_off.wrapping_sub(srh_off);
        let len_remaining = low8(u64::from(partial_srh_len % 8));
        let mut new_pad = 8_u8.wrapping_sub(len_remaining);
        if new_pad == 1 {
            new_pad = 9;
        } else if new_pad == 8 {
            new_pad = 0;
        }
        update_tlv_pad(skb.cast(), u32::from(new_pad), pad_size, pad_off)
    }

    #[inline(never)]
    fn __add_egr_x(
        context: &SkBuff<BPF_PROG_TYPE_LWT_SEG6LOCAL>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let hi: u64 = 0xfc42000000000000;
        let lo: u64 = 0x1;
        let srh = get_srh(packet);
        let new_flags: u8 = 1 << 4;
        let mut addr = [0_u8; 16];
        if srh.is_null() {
            return 2;
        }
        let tlv: [u8; 20] = [
            2, 18, 0, 0, 0xfd, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
            0x0, 0x0, 0x0, 0x0, 0x0, 0x4,
        ];
        let err = add_tlv(
            skb.cast(),
            packet.as_ptr(),
            srh,
            low32((load8(srh, 1) + 1) << 3),
            tlv.as_ptr(),
            20,
        );
        if err != 0 {
            return 2;
        }
        let offset: u32 = 40 + 5;
        let err = bpf_lwt_seg6_store_bytes(
            skb,
            u64::from(offset),
            ptr::from_ref(&new_flags),
            1,
        )
        .cast_signed();
        if err != 0 {
            return 2;
        }
        let a = addr.as_mut_ptr();
        store64(a, 8, lo.to_be());
        store64(a, 0, hi.to_be());
        let err = bpf_lwt_seg6_action(skb, 2, a, 16).cast_signed();
        if err != 0 {
            return 2;
        }
        7
    }

    pending!(__add_egr_x => [LinuxSafe, XDP]);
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
    fn xdp_drop_vlan_4011(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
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
    fn xdp_vlan_change(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
    ) -> u64 {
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

    #[inline(never)]
    fn xdp_vlan_remove_outer(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_mut_ptr_range();
        let data = range.start;
        let mut pkt = [0_u8; 10];
        if !parse_eth_frame(data, range.end, pkt.as_mut_ptr()) {
            return 0;
        }
        if load8(pkt.as_ptr(), 8) == 0 {
            return 2;
        }
        let dest = data.wrapping_add(4);
        let head = load64(data, 0);
        let tail = load32(data, 8);
        store64(dest, 0, head);
        store32(dest, 8, tail);
        bpf_xdp_adjust_head(context, 4);
        2
    }

    #[inline(always)]
    fn shift_mac_4bytes_32bit(data: *mut u8) {
        let p = data;
        store32(p, 12, load32(p, 8));
        store32(p, 8, load32(p, 4));
        store32(p, 4, load32(p, 0));
    }

    #[inline(never)]
    fn xdp_vlan_remove_outer2(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_mut_ptr_range();
        let data = range.start;
        let orig_eth = data;
        let mut pkt = [0_u8; 10];
        if !parse_eth_frame(orig_eth, range.end, pkt.as_mut_ptr()) {
            return 0;
        }
        if load8(pkt.as_ptr(), 8) == 0 {
            return 2;
        }
        shift_mac_4bytes_32bit(data);
        bpf_xdp_adjust_head(context, 4);
        2
    }

    #[inline(never)]
    fn tc_vlan_push(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        bpf_skb_vlan_push(context, u64::from(0x8100_u16.to_be()), 4011);
        0
    }

    pending!(
        xdp_drop_vlan_4011,
        xdp_vlan_change,
        xdp_vlan_remove_outer,
        xdp_vlan_remove_outer2,
        tc_vlan_push,
        => [LinuxSafe, XDP]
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
    static STATS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static DUT_STATS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static CPU_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_CPUMAP, 4, 8, 1, 0);
    static DEV_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_DEVMAP, 4, 8, 1, 0);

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

    #[inline(always)]
    fn xdp_update_stats(
        data: *const u8,
        data_end: *const u8,
        tx: bool,
        dut: bool,
        stats: &'static BpfMap,
        dut_stats: &'static BpfMap,
        addrs: (&[u8; 16], &[u8; 16]),
    ) -> i32 {
        let key = 0_u32;
        if xdp_process_echo_packet(data, data_end, tx, addrs.0, addrs.1) != 0 {
            return -22;
        }
        let val = if dut {
            bpf_map_lookup_elem(dut_stats, ptr::from_ref(&key).cast())
        } else {
            bpf_map_lookup_elem(stats, ptr::from_ref(&key).cast())
        };
        if !val.is_null() {
            unsafe { AtomicU32::from_ptr(val.cast()) }.fetch_add(1, Relaxed);
        }
        0
    }

    #[inline(always)]
    fn swap_mac(eh: *mut u8) {
        let mut tmp_mac = [0_u8; 6];
        let tmp = tmp_mac.as_mut_ptr();
        for i in 0..6_isize {
            store8(tmp, i, load8(eh, 6 + i));
        }
        for i in 0..6_isize {
            store8(eh, 6 + i, load8(eh, i));
        }
        for i in 0..6_isize {
            store8(eh, i, load8(tmp, i));
        }
    }

    #[inline(never)]
    fn xdp_tester_check_tx(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        tester_addr: &[u8; 16],
        dut_addr: &[u8; 16],
    ) -> u64 {
        let range = packet.as_ptr_range();
        let addrs = (tester_addr, dut_addr);
        xdp_update_stats(
            range.start,
            range.end,
            true,
            false,
            &STATS,
            &DUT_STATS,
            addrs,
        );
        2
    }

    #[inline(never)]
    fn xdp_tester_check_rx(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        tester_addr: &[u8; 16],
        dut_addr: &[u8; 16],
    ) -> u64 {
        let range = packet.as_ptr_range();
        let addrs = (tester_addr, dut_addr);
        xdp_update_stats(
            range.start,
            range.end,
            false,
            false,
            &STATS,
            &DUT_STATS,
            addrs,
        );
        2
    }

    #[inline(never)]
    fn xdp_do_pass(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        tester_addr: &[u8; 16],
        dut_addr: &[u8; 16],
    ) -> u64 {
        let range = packet.as_ptr_range();
        let addrs = (tester_addr, dut_addr);
        xdp_update_stats(
            range.start,
            range.end,
            true,
            true,
            &STATS,
            &DUT_STATS,
            addrs,
        );
        2
    }

    #[inline(never)]
    fn xdp_do_drop(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        tester_addr: &[u8; 16],
        dut_addr: &[u8; 16],
    ) -> u64 {
        let range = packet.as_ptr_range();
        let addrs = (tester_addr, dut_addr);
        if xdp_update_stats(
            range.start,
            range.end,
            true,
            true,
            &STATS,
            &DUT_STATS,
            addrs,
        ) != 0
        {
            return 2;
        }
        1
    }

    #[inline(never)]
    fn xdp_do_aborted(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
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

    #[inline(never)]
    fn xdp_do_tx(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
        tester_addr: &[u8; 16],
        dut_addr: &[u8; 16],
    ) -> u64 {
        let range = packet.as_mut_ptr_range();
        let data = range.start;
        let eh = data;
        let addrs = (tester_addr, dut_addr);
        if xdp_update_stats(
            data, range.end, true, true, &STATS, &DUT_STATS, addrs,
        ) != 0
        {
            return 2;
        }
        swap_mac(eh);
        3
    }

    #[inline(never)]
    fn xdp_do_redirect(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        tester_addr: &[u8; 16],
        dut_addr: &[u8; 16],
    ) -> u64 {
        let cpu_map = &raw const CPU_MAP;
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
        bpf_redirect_map(cpu_map, 0, 0)
    }

    #[inline(never)]
    fn xdp_exception(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let dut_stats = &raw const DUT_STATS;
        let key = 0_u32;
        let val = bpf_map_lookup_elem(dut_stats, ptr::from_ref(&key).cast());
        if !val.is_null() {
            unsafe { AtomicU32::from_ptr(val.cast()) }.fetch_add(1, Relaxed);
        }
        0
    }

    #[inline(never)]
    fn tp_xdp_cpumap_kthread(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let dut_stats = &raw const DUT_STATS;
        let key = 0_u32;
        let val = bpf_map_lookup_elem(dut_stats, ptr::from_ref(&key).cast());
        if !val.is_null() {
            unsafe { AtomicU32::from_ptr(val.cast()) }.fetch_add(1, Relaxed);
        }
        0
    }

    #[inline(never)]
    fn xdp_do_redirect_cpumap(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP_CPUMAP>,
        packet: &mut [u8],
        tester_addr: &[u8; 16],
        dut_addr: &[u8; 16],
    ) -> u64 {
        let dev_map = &raw const DEV_MAP;
        let range = packet.as_mut_ptr_range();
        let data = range.start;
        let eh = data;
        if xdp_process_echo_packet(data, range.end, true, tester_addr, dut_addr)
            != 0
        {
            return 2;
        }
        swap_mac(eh);
        bpf_redirect_map(dev_map, 0, 0)
    }

    holds!(xdp_exception, tp_xdp_cpumap_kthread => [LinuxSafe, XDP]);
    pending!(
        xdp_tester_check_tx,
        xdp_tester_check_rx,
        xdp_do_pass,
        xdp_do_drop,
        xdp_do_aborted,
        xdp_do_tx,
        xdp_do_redirect,
        xdp_do_redirect_cpumap,
        => [LinuxSafe, XDP]
    );
};

/// `progs/xdpwall.c:318`, `edgewall`, over the hash maps `v6_addr_map`
/// (`struct in6_addr` to `bool`) and `v4_addr_map` (`__u32` to `bool`), the
/// LPM trie `v4_lpm_val_map` (the 8-byte `struct v4_lpm_key`: `prefixlen` 0,
/// `src` 4, to `struct v4_lpm_val` with `val` at 8) and the arrays
/// `tcp_port_map` (`__u8`) and `udp_port_map` (`__u16`), each of 16 entries:
/// the `xdp` program fills the zeroed `struct fw_match_info` and `struct
/// pkt_info` (`type`, the IP header pointer `ip`, `sport`, `dport`,
/// `trans_hdr_offset`, `proto`, `flags`). It returns `XDP_DROP` (1) where
/// the Ethernet header passes `data_end`, `h_proto` differs from
/// `bpf_htons(ETH_P_IPV6)` or `parse_ipv6_gue` answers an error: the IPv6
/// header at 14 within `data_end` (`BAD_IP6_HDR` 1) sets `V6` (2),
/// `nexthdr` and `trans_hdr_offset` 54, and for `IPPROTO_UDP`
/// `parse_gue_v6` checks the UDP header (`BAD_IP6_HDR`), answers `NO_ERR`
/// unless its `dest` is `bpf_htons(6666)`, sets `TUNNEL` (1), checks the
/// first encapsulated byte (`BAD_IP6GUE_HDR` 3) and takes an inner IPv6
/// header where `byte & 0x30` holds nonzero and an inner IPv4 header
/// otherwise (`BAD_IP6GUE_HDR` where it passes `data_end`), adding 48 or 28
/// to `trans_hdr_offset`. The program returns `XDP_PASS` (2) for
/// `IPPROTO_ICMPV6` (58) and `XDP_DROP` for a protocol other than TCP and
/// UDP; `filter_src_dst_ip` looks the source address up in `v6_addr_map`,
/// or the IPv4 source in `v4_addr_map` and both IPv4 addresses in the trie
/// at `prefixlen` 32; `get_transport_hdr` answers null where the offset
/// passes 255 or `data + offset` passes `data_end` (`XDP_DROP`);
/// `filter_transport_hdr` parses the 20-byte TCP header (`sport`, `dport`,
/// and the flags `TCP_SYN` 2, `TCP_ACK` 8 or `TCP_RST` 0x10 where
/// `tcp_flag_word(tcp)` masked by `TCP_FLAG_ACK | TCP_FLAG_RST |
/// TCP_FLAG_SYN | TCP_FLAG_FIN` holds that flag alone) or the 8-byte UDP
/// header and looks the ports up (`XDP_DROP` where the header passes
/// `data_end`). The program returns `XDP_PASS` for TCP without `TCP_SYN` and
/// `XDP_DROP` otherwise. `prog_tests/xdpwall.c` states
/// `ASSERT_OK_PTR(skel, ...)` on `xdpwall__open_and_load()`: the kernel loads
/// the program.
const _: () = {
    static V6_ADDR_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 16, 1, 16, 0);
    static V4_ADDR_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 1, 16, 0);
    static V4_LPM_VAL_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LPM_TRIE, 8, 12, 16, BPF_F_NO_PREALLOC);
    static TCP_PORT_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 1, 16, 0);
    static UDP_PORT_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 2, 16, 0);

    #[repr(C)]
    struct FwMatchInfo {
        v4_src_ip_match: u8,
        v6_src_ip_match: u8,
        v4_src_prefix_match: u8,
        v4_dst_prefix_match: u8,
        tcp_dp_match: u8,
        udp_sp_match: u16,
        udp_dp_match: u16,
        is_tcp: bool,
        is_tcp_syn: bool,
    }

    #[repr(C)]
    struct PktInfo {
        r#type: u32,
        ip: *const u8,
        sport: i32,
        dport: i32,
        trans_hdr_offset: u16,
        proto: u8,
        flags: u8,
    }

    #[inline(always)]
    fn parse_ethhdr(data: *const u8, data_end: *const u8) -> *const u8 {
        let eth = data;
        if eth.wrapping_add(14) > data_end {
            return ptr::null();
        }
        eth
    }

    #[inline(always)]
    fn filter_ipv6_addr(ipv6addr: *const u8) -> u8 {
        let leaf = bpf_map_lookup_elem(&raw const V6_ADDR_MAP, ipv6addr);
        if leaf.is_null() {
            0
        } else {
            low8(load8(leaf, 0))
        }
    }

    #[inline(always)]
    fn filter_ipv4_addr(ipaddr: u32) -> u8 {
        let leaf = bpf_map_lookup_elem(
            &raw const V4_ADDR_MAP,
            ptr::from_ref(&ipaddr).cast(),
        );
        if leaf.is_null() {
            0
        } else {
            low8(load8(leaf, 0))
        }
    }

    #[inline(always)]
    fn filter_ipv4_lpm(ipaddr: u32) -> u8 {
        let mut v4_key = [0_u8; 8];
        let k = v4_key.as_mut_ptr();
        store32(k, 4, u64::from(ipaddr));
        store32(k, 0, 32);
        let lpm_val = bpf_map_lookup_elem(&raw const V4_LPM_VAL_MAP, k);
        if lpm_val.is_null() {
            0
        } else {
            low8(load8(lpm_val, 8))
        }
    }

    #[inline(always)]
    fn filter_src_dst_ip(info: &PktInfo, match_info: &mut FwMatchInfo) {
        if info.r#type == 2 {
            match_info.v6_src_ip_match =
                filter_ipv6_addr(info.ip.wrapping_add(8));
        } else if info.r#type == 1 {
            match_info.v4_src_ip_match =
                filter_ipv4_addr(low32(load32(info.ip, 12)));
            match_info.v4_src_prefix_match =
                filter_ipv4_lpm(low32(load32(info.ip, 12)));
            match_info.v4_dst_prefix_match =
                filter_ipv4_lpm(low32(load32(info.ip, 16)));
        }
    }

    #[inline(always)]
    fn get_transport_hdr(
        offset: u16,
        data: *const u8,
        data_end: *const u8,
    ) -> *const u8 {
        if offset > 255 || data.wrapping_add(usize::from(offset)) > data_end {
            return ptr::null();
        }
        data.wrapping_add(usize::from(offset))
    }

    #[inline(always)]
    fn tcphdr_only_contains_flag(tcp: *const u8, flag: u32) -> bool {
        (low32(load32(tcp, 12))
            & (0x0010_0000_u32.to_be()
                | 0x0004_0000_u32.to_be()
                | 0x0002_0000_u32.to_be()
                | 0x0001_0000_u32.to_be()))
            == flag
    }

    #[inline(always)]
    fn set_tcp_flags(info: &mut PktInfo, tcp: *const u8) {
        if tcphdr_only_contains_flag(tcp, 0x0002_0000_u32.to_be()) {
            info.flags |= 0x2;
        } else if tcphdr_only_contains_flag(tcp, 0x0010_0000_u32.to_be()) {
            info.flags |= 0x8;
        } else if tcphdr_only_contains_flag(tcp, 0x0004_0000_u32.to_be()) {
            info.flags |= 0x10;
        }
    }

    #[inline(always)]
    fn parse_tcp(
        info: &mut PktInfo,
        transport_hdr: *const u8,
        data_end: *const u8,
    ) -> bool {
        let tcp = transport_hdr;
        if tcp.wrapping_add(20) > data_end {
            return false;
        }
        info.sport = i32::from(low16(load16(tcp, 0)).swap_bytes());
        info.dport = i32::from(low16(load16(tcp, 2)).swap_bytes());
        set_tcp_flags(info, tcp);
        true
    }

    #[inline(always)]
    fn parse_udp(
        info: &mut PktInfo,
        transport_hdr: *const u8,
        data_end: *const u8,
    ) -> bool {
        let udp = transport_hdr;
        if udp.wrapping_add(8) > data_end {
            return false;
        }
        info.sport = i32::from(low16(load16(udp, 0)).swap_bytes());
        info.dport = i32::from(low16(load16(udp, 2)).swap_bytes());
        true
    }

    #[inline(always)]
    fn filter_tcp_port(port: i32) -> u8 {
        let leaf = bpf_map_lookup_elem(
            &raw const TCP_PORT_MAP,
            ptr::from_ref(&port).cast(),
        );
        if leaf.is_null() {
            0
        } else {
            low8(load8(leaf, 0))
        }
    }

    #[inline(always)]
    fn filter_udp_port(port: i32) -> u16 {
        let leaf = bpf_map_lookup_elem(
            &raw const UDP_PORT_MAP,
            ptr::from_ref(&port).cast(),
        );
        if leaf.is_null() {
            0
        } else {
            low16(load16(leaf, 0))
        }
    }

    #[inline(always)]
    fn filter_transport_hdr(
        transport_hdr: *const u8,
        data_end: *const u8,
        info: &mut PktInfo,
        match_info: &mut FwMatchInfo,
    ) -> bool {
        if info.proto == 6 {
            if !parse_tcp(info, transport_hdr, data_end) {
                return false;
            }
            match_info.is_tcp = true;
            match_info.is_tcp_syn = (info.flags & 0x2) > 0;
            match_info.tcp_dp_match = filter_tcp_port(info.dport);
        } else if info.proto == 17 {
            if !parse_udp(info, transport_hdr, data_end) {
                return false;
            }
            match_info.udp_dp_match = filter_udp_port(info.dport);
            match_info.udp_sp_match = filter_udp_port(info.sport);
        }
        true
    }

    #[inline(always)]
    fn parse_gue_v6(
        info: &mut PktInfo,
        ip6h: *const u8,
        data_end: *const u8,
    ) -> u8 {
        let udp = ip6h.wrapping_add(40);
        let encap_data = udp.wrapping_add(8);
        if udp.wrapping_add(8) > data_end {
            return 1;
        }
        if load16(udp, 2) != u64::from(6666_u16.to_be()) {
            return 0;
        }
        info.flags |= 0x1;
        if encap_data.wrapping_add(1) > data_end {
            return 3;
        }
        if load8(encap_data, 0) & 0x30 != 0 {
            let inner_ip6h = encap_data;
            if inner_ip6h.wrapping_add(40) > data_end {
                return 3;
            }
            info.r#type = 2;
            info.proto = low8(load8(inner_ip6h, 6));
            info.ip = inner_ip6h;
            info.trans_hdr_offset = info.trans_hdr_offset.wrapping_add(40 + 8);
        } else {
            let inner_ip4h = encap_data;
            if inner_ip4h.wrapping_add(20) > data_end {
                return 3;
            }
            info.r#type = 1;
            info.proto = low8(load8(inner_ip4h, 9));
            info.ip = inner_ip4h;
            info.trans_hdr_offset = info.trans_hdr_offset.wrapping_add(20 + 8);
        }
        0
    }

    #[inline(always)]
    fn parse_ipv6_gue(
        info: &mut PktInfo,
        data: *const u8,
        data_end: *const u8,
    ) -> u8 {
        let ip6h = data.wrapping_add(14);
        if ip6h.wrapping_add(40) > data_end {
            return 1;
        }
        info.proto = low8(load8(ip6h, 6));
        info.ip = ip6h;
        info.r#type = 2;
        info.trans_hdr_offset = 14 + 40;
        if info.proto == 17 {
            return parse_gue_v6(info, ip6h, data_end);
        }
        0
    }

    #[inline(never)]
    fn edgewall(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let mut match_info = FwMatchInfo {
            v4_src_ip_match: 0,
            v6_src_ip_match: 0,
            v4_src_prefix_match: 0,
            v4_dst_prefix_match: 0,
            tcp_dp_match: 0,
            udp_sp_match: 0,
            udp_dp_match: 0,
            is_tcp: false,
            is_tcp_syn: false,
        };
        let mut info = PktInfo {
            r#type: 0,
            ip: ptr::null(),
            sport: 0,
            dport: 0,
            trans_hdr_offset: 0,
            proto: 0,
            flags: 0,
        };
        let eth = parse_ethhdr(data, data_end);
        if eth.is_null() {
            return 1;
        }
        let proto = low32(load16(eth, 12));
        if proto != u32::from(0x86DD_u16.to_be()) {
            return 1;
        }
        if parse_ipv6_gue(&mut info, data, data_end) != 0 {
            return 1;
        }
        if info.proto == 58 {
            return 2;
        }
        if info.proto != 6 && info.proto != 17 {
            return 1;
        }
        filter_src_dst_ip(&info, &mut match_info);
        let transport_hdr =
            get_transport_hdr(info.trans_hdr_offset, data, data_end);
        if transport_hdr.is_null() {
            return 1;
        }
        let filter_res = filter_transport_hdr(
            transport_hdr,
            data_end,
            &mut info,
            &mut match_info,
        );
        if !filter_res {
            return 1;
        }
        if match_info.is_tcp && !match_info.is_tcp_syn {
            return 2;
        }
        1
    }

    pending!(edgewall => [LinuxSafe, XDP]);
};

/// `progs/test_tc_dtime.c:214` to `:360`, `egress_host`, `ingress_host`,
/// `ingress_fwdns_prio100`, `egress_fwdns_prio100`, `ingress_fwdns_prio101`
/// and `egress_fwdns_prio101`, over the frozen `.rodata` `IFINDEX_SRC` and
/// `IFINDEX_DST` and the `.bss` globals `__u32 dtimes[__NR_TESTS][__MAX_CNT]`
/// and `errs[__NR_TESTS][__MAX_CNT]` (10 by 7) and `__u32 test`: the
/// `static` functions `inc_dtimes` and `inc_errs` add 1 at `[test][idx]`, or
/// at `[UKN_TEST][idx]` (9) where `test` reaches `__NR_TESTS`;
/// `skb_get_type` answers -1 where the IPv4 (`skb->protocol` 16 of
/// `__bpf_htons(ETH_P_IP)`) or IPv6 header after the 14-byte Ethernet header
/// or the TCP or UDP header after it passes `data_end`, 0 for another
/// protocol, a source address of neither namespace (`ip4_src`
/// `__bpf_htonl(0xac100164)`, `ip4_dst` `__bpf_htonl(0xac100264)`, the two
/// IPv6 addresses compared word by word through `v6_equal`), a transport
/// protocol other than `get_proto()` (UDP for the tests 3, 4, 7 and 8, TCP
/// otherwise) or a port other than `__bpf_htons(50000 + test)`, and `ns << 8
/// | inet_proto` for the test traffic. Each `tc` program returns
/// `TC_ACT_SHOT` (2) for -1; the `prio101` programs return it for 0 too, and
/// the others `TC_ACT_OK` (0). The programs count `skb->tstamp` (152) and
/// `skb->tstamp_type` (180) against the magics `EGRESS_ENDHOST_MAGIC`
/// (0x0b9fbeef), `INGRESS_FWDNS_MAGIC` (0x1b9fbeef) and `EGRESS_FWDNS_MAGIC`
/// (0x2b9fbeef) and the clocks `BPF_SKB_CLOCK_REALTIME` (0),
/// `BPF_SKB_CLOCK_MONOTONIC` (1) and `BPF_SKB_CLOCK_TAI` (2), store a magic
/// or 0 into `skb->tstamp` (for `TCP_IP6_CLEAR_DTIME`, test 0) or set it
/// through `bpf_skb_set_tstamp(skb, magic, BPF_SKB_CLOCK_MONOTONIC)`,
/// counting a failure at `SET_DTIME` (6); the `prio100` programs return
/// `TC_ACT_UNSPEC` (-1), `ingress_fwdns_prio101` returns
/// `bpf_redirect_neigh(IFINDEX_DST, NULL, 0, 0)` for the source namespace and
/// `IFINDEX_SRC` otherwise where `bpf_fwd()` (`test < TCP_IP4_RT_FWD`, 5)
/// holds and `TC_ACT_OK` otherwise, and the egress programs return
/// `TC_ACT_OK`. `prog_tests/tc_redirect.c` sets the two indexes and states
/// `ASSERT_OK(err, "test_tc_dtime__load")`: the kernel loads the six
/// programs.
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
    fn skb_proto(r#type: i32) -> i32 {
        r#type & 0xff
    }

    #[inline(always)]
    fn skb_ns(r#type: i32) -> i32 {
        (r#type >> 8) & 0xff
    }

    #[inline(always)]
    fn fwdns_clear_dtime(g: &Globals) -> bool {
        g.test == 0
    }

    #[inline(always)]
    fn bpf_fwd(g: &Globals) -> bool {
        g.test < 5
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
    fn skb_get_type(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        g: &Globals,
    ) -> i32 {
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
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        g: &mut Globals,
    ) -> u64 {
        let skb = ptr::from_mut(context).cast::<u8>();
        let skb_type = skb_get_type(skb.cast(), packet, g);
        if skb_type == -1 {
            return 2;
        }
        if skb_type == 0 {
            return 0;
        }
        if skb_proto(skb_type) == 6 {
            if load8(skb, 180) == 1 && load64(skb, 152) != 0 {
                inc_dtimes(g, 5);
            } else {
                inc_errs(g, 5);
            }
        } else if skb_proto(skb_type) == 17 {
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
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        g: &mut Globals,
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let skb_type = skb_get_type(skb.cast(), packet, g);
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
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        g: &mut Globals,
    ) -> u64 {
        let skb = ptr::from_mut(context).cast::<u8>();
        let skb_type = skb_get_type(skb.cast(), packet, g);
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
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        g: &mut Globals,
    ) -> u64 {
        let skb = ptr::from_mut(context).cast::<u8>();
        let skb_type = skb_get_type(skb.cast(), packet, g);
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

    #[inline(never)]
    fn ingress_fwdns_prio101(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        g: &mut Globals,
        ifindex_src: &u32,
        ifindex_dst: &u32,
    ) -> u64 {
        let skb = ptr::from_mut(context).cast::<u8>();
        let skb_type = skb_get_type(skb.cast(), packet, g);
        if skb_type == -1 || skb_type == 0 {
            return 2;
        }
        if load8(skb, 180) != 0 {
            if fwdns_clear_dtime(g)
                || (load8(skb, 180) != 1 && load8(skb, 180) != 2)
                || load64(skb, 152) != 0x0b9fbeef
            {
                inc_errs(g, 1);
            } else {
                inc_dtimes(g, 1);
            }
        } else if !fwdns_clear_dtime(g) {
            inc_errs(g, 1);
        }
        if load8(skb, 180) == 1 {
            store64(skb, 152, 0x1b9fbeef);
        } else if bpf_skb_set_tstamp(skb, 0x1b9fbeef, 1).cast_signed() != 0 {
            inc_errs(g, 6);
        }
        if skb_ns(skb_type) == 1 {
            if bpf_fwd(g) {
                bpf_redirect_neigh(u64::from(*ifindex_dst), ptr::null(), 0, 0)
                    .cast_signed()
                    .cast_unsigned()
            } else {
                0
            }
        } else if bpf_fwd(g) {
            bpf_redirect_neigh(u64::from(*ifindex_src), ptr::null(), 0, 0)
        } else {
            0
        }
    }

    #[inline(never)]
    fn egress_fwdns_prio101(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        g: &mut Globals,
    ) -> u64 {
        let skb = ptr::from_mut(context).cast::<u8>();
        let skb_type = skb_get_type(skb.cast(), packet, g);
        if skb_type == -1 || skb_type == 0 {
            return 2;
        }
        if load8(skb, 180) != 0 {
            if fwdns_clear_dtime(g)
                || load8(skb, 180) != 1
                || load64(skb, 152) != 0x1b9fbeef
            {
                inc_errs(g, 3);
            } else {
                inc_dtimes(g, 3);
            }
        } else if !fwdns_clear_dtime(g) {
            inc_errs(g, 3);
        }
        if load8(skb, 180) == 1 {
            store64(skb, 152, 0x2b9fbeef);
        } else if bpf_skb_set_tstamp(skb, 0x2b9fbeef, 1).cast_signed() != 0 {
            inc_errs(g, 6);
        }
        0
    }

    pending!(
        egress_host,
        ingress_host,
        ingress_fwdns_prio100,
        egress_fwdns_prio100,
        ingress_fwdns_prio101,
        egress_fwdns_prio101,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_lwt_seg6local.c:288` to `:401`, `__encap_srh`, `__add_egr_x`,
/// `__pop_egr` and `__inspect_t`, over the read-only packet of the `lwt_in`
/// and `lwt_seg6local` programs: `get_srh`, `update_tlv_pad` and `add_tlv`
/// read as in `progs/test_seg6_loop.c`, with the TLV walk of
/// `is_valid_tlv_boundary` unrolled over 10 steps of an `int i`
/// (`__pragma_loop_unroll_full`). `delete_tlv` adds `srh_off` to the offset,
/// walks the TLVs, loads the 2-byte TLV at the offset, shrinks the header
/// through `bpf_lwt_seg6_adjust_srh(skb, tlv_off, -(sizeof(tlv) + tlv.len))`
/// and pads it the same way; `has_egr_tlv` loads the TLV at
/// `sizeof(struct ip6_t) + sizeof(struct ip6_srh_t) + ((first_segment + 1)
/// << 4)` and answers 1 for an Egress TLV (`SR6_TLV_EGRESS` 2, length 18)
/// whose 16-byte address at `tlv_offset + 4` reads `fd00::4`. `__encap_srh`
/// fills the 72-byte `srh_buf` (`hdrlen` 8, `type` 4, `segments_left` and
/// `first_segment` 3, flags and tag 0, the four segments `fd00::4` down to
/// `fd00::1`, `bpf_cpu_to_be64(4 - lo)` and `bpf_cpu_to_be64(hi)` per step
/// of the unrolled loop), pushes it through `bpf_lwt_push_encap(skb, 0,
/// srh, 72)` (`BPF_LWT_ENCAP_SEG6`) and returns `BPF_DROP` (2) where it
/// fails and `BPF_REDIRECT` (7) otherwise; `__add_egr_x` adds the Egress TLV
/// `fd00::4` as in `progs/test_seg6_loop.c`; `__pop_egr` returns `BPF_DROP`
/// unless the flags (5) hold `SR6_FLAG_ALERT` (0x10), `hdrlen` 11 and the
/// Egress TLV, deletes the TLV at `8 + (first_segment + 1) * 16`, stores the
/// flags 0 at 45 and the tag `bpf_htons(2442)` at 46 and returns `BPF_OK`
/// (0); `__inspect_t` returns `BPF_DROP` unless the flags hold 0, the tag
/// `bpf_htons(2442)` and `hdrlen` 8, applies `SEG6_LOCAL_ACTION_END_T` (3)
/// with the `int table` 117 and returns `BPF_REDIRECT`.
/// `prog_tests/lwt_seg6local.c` states `SYS(fail, "ip -n %s2 -6 route add
/// fb00::6 encap bpf in obj %s sec encap_srh dev veth2", ...)` and the
/// `encap seg6local action End.BPF endpoint obj %s sec add_egr_x`, `sec
/// pop_egr` and `sec inspect_t` routes, each ending the test where the load
/// fails: the kernel loads the four programs.
const _: () = {
    #[inline(always)]
    fn get_srh(packet: &[u8]) -> *const u8 {
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let mut cursor = range.start;
        let ipver = cursor;
        if ipver.wrapping_add(1) > data_end {
            return ptr::null();
        }
        if load8(ipver, 0) >> 4 != 6 {
            return ptr::null();
        }
        let ip = cursor;
        cursor = cursor.wrapping_add(40);
        if ip.wrapping_add(40) > data_end {
            return ptr::null();
        }
        if load8(ip, 6) != 43 {
            return ptr::null();
        }
        let srh = cursor;
        if srh.wrapping_add(8) > data_end {
            return ptr::null();
        }
        if load8(srh, 2) != 4 {
            return ptr::null();
        }
        srh
    }

    #[inline(always)]
    fn update_tlv_pad(
        skb: *const SkBuff<BPF_PROG_TYPE_LWT_SEG6LOCAL>,
        new_pad: u32,
        old_pad: u32,
        pad_off: u32,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        if new_pad != old_pad {
            let err = bpf_lwt_seg6_adjust_srh(
                skb,
                u64::from(pad_off),
                i64::from(
                    new_pad.cast_signed().wrapping_sub(old_pad.cast_signed()),
                )
                .cast_unsigned(),
            )
            .cast_signed();
            if err != 0 {
                return low32(err.cast_unsigned()).cast_signed();
            }
        }
        if new_pad > 0 {
            let mut pad_tlv_buf = [0_u8; 16];
            let pad_tlv = pad_tlv_buf.as_mut_ptr();
            store8(pad_tlv, 0, 4);
            store8(pad_tlv, 1, u64::from(new_pad.wrapping_sub(2)));
            let err = bpf_lwt_seg6_store_bytes(
                skb,
                u64::from(pad_off),
                pad_tlv,
                u64::from(new_pad),
            )
            .cast_signed();
            if err != 0 {
                return low32(err.cast_unsigned()).cast_signed();
            }
        }
        0
    }

    #[inline(always)]
    fn is_valid_tlv_boundary(
        skb: *const SkBuff<BPF_PROG_TYPE_LWT_SEG6LOCAL>,
        data: *const u8,
        srh: *const u8,
        tlv_off: &mut u32,
        pad_size: &mut u32,
        pad_off: &mut u32,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let mut offset_valid = 0;
        let srh_off = low32(address(srh).wrapping_sub(address(data)));
        let mut cur_off =
            low32(u64::from(srh_off) + 8 + 16 * (load8(srh, 4) + 1));
        *pad_off = 0;
        for _i in 0..10_i32 {
            let mut tlv = [0_u8; 2];
            if cur_off == *tlv_off {
                offset_valid = 1;
            }
            if cur_off >= srh_off.wrapping_add(low32((load8(srh, 1) + 1) << 3))
            {
                break;
            }
            let err = bpf_skb_load_bytes(
                skb,
                u64::from(cur_off),
                tlv.as_mut_ptr(),
                2,
            )
            .cast_signed();
            if err != 0 {
                return low32(err.cast_unsigned()).cast_signed();
            }
            if tlv[0] == 4 {
                *pad_size = u32::from(tlv[1]) + 2;
                *pad_off = cur_off;
                if *tlv_off == srh_off {
                    *tlv_off = cur_off;
                    offset_valid = 1;
                }
                break;
            } else if tlv[0] == 5 {
                break;
            }
            cur_off = cur_off.wrapping_add(2 + u32::from(tlv[1]));
        }
        if *pad_off == 0 {
            *pad_off = cur_off;
        }
        if *tlv_off == u32::MAX {
            *tlv_off = cur_off;
        } else if offset_valid == 0 {
            return -22;
        }
        0
    }

    #[inline(always)]
    fn add_tlv(
        skb: *const SkBuff<BPF_PROG_TYPE_LWT_SEG6LOCAL>,
        data: *const u8,
        srh: *const u8,
        mut tlv_off: u32,
        itlv: *const u8,
        tlv_size: u8,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let srh_off = low32(address(srh).wrapping_sub(address(data)));
        let mut pad_off = 0_u32;
        let mut pad_size = 0_u32;
        if tlv_off != u32::MAX {
            tlv_off = tlv_off.wrapping_add(srh_off);
        }
        if load8(itlv, 0) == 4 || load8(itlv, 0) == 5 {
            return -22;
        }
        let err = is_valid_tlv_boundary(
            skb.cast(),
            data,
            srh,
            &mut tlv_off,
            &mut pad_size,
            &mut pad_off,
        );
        if err != 0 {
            return err;
        }
        let err = bpf_lwt_seg6_adjust_srh(
            skb,
            u64::from(tlv_off),
            i64::from(low32(2 + load8(itlv, 1)).cast_signed()).cast_unsigned(),
        )
        .cast_signed();
        if err != 0 {
            return low32(err.cast_unsigned()).cast_signed();
        }
        let err = bpf_lwt_seg6_store_bytes(
            skb,
            u64::from(tlv_off),
            itlv,
            u64::from(u32::from(tlv_size)),
        )
        .cast_signed();
        if err != 0 {
            return low32(err.cast_unsigned()).cast_signed();
        }
        pad_off = pad_off.wrapping_add(low32(2 + load8(itlv, 1)));
        let partial_srh_len = pad_off.wrapping_sub(srh_off);
        let len_remaining = low8(u64::from(partial_srh_len % 8));
        let mut new_pad = 8_u8.wrapping_sub(len_remaining);
        if new_pad == 1 {
            new_pad = 9;
        } else if new_pad == 8 {
            new_pad = 0;
        }
        update_tlv_pad(skb.cast(), u32::from(new_pad), pad_size, pad_off)
    }

    #[inline(always)]
    fn delete_tlv(
        skb: *const SkBuff<BPF_PROG_TYPE_LWT_SEG6LOCAL>,
        data: *const u8,
        srh: *const u8,
        mut tlv_off: u32,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let srh_off = low32(address(srh).wrapping_sub(address(data)));
        let mut pad_off = 0_u32;
        let mut pad_size = 0_u32;
        let mut tlv = [0_u8; 2];
        tlv_off = tlv_off.wrapping_add(srh_off);
        let err = is_valid_tlv_boundary(
            skb.cast(),
            data,
            srh,
            &mut tlv_off,
            &mut pad_size,
            &mut pad_off,
        );
        if err != 0 {
            return err;
        }
        let err =
            bpf_skb_load_bytes(skb, u64::from(tlv_off), tlv.as_mut_ptr(), 2)
                .cast_signed();
        if err != 0 {
            return low32(err.cast_unsigned()).cast_signed();
        }
        let err = bpf_lwt_seg6_adjust_srh(
            skb,
            u64::from(tlv_off),
            i64::from(
                low32((2 + u64::from(tlv[1])).wrapping_neg()).cast_signed(),
            )
            .cast_unsigned(),
        )
        .cast_signed();
        if err != 0 {
            return low32(err.cast_unsigned()).cast_signed();
        }
        pad_off = pad_off.wrapping_sub(2 + u32::from(tlv[1]));
        let partial_srh_len = pad_off.wrapping_sub(srh_off);
        let len_remaining = low8(u64::from(partial_srh_len % 8));
        let mut new_pad = 8_u8.wrapping_sub(len_remaining);
        if new_pad == 1 {
            new_pad = 9;
        } else if new_pad == 8 {
            new_pad = 0;
        }
        update_tlv_pad(skb.cast(), u32::from(new_pad), pad_size, pad_off)
    }

    #[inline(always)]
    fn has_egr_tlv(
        skb: *const SkBuff<BPF_PROG_TYPE_LWT_SEG6LOCAL>,
        srh: *const u8,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let tlv_offset =
            low32(40 + 8 + ((load8(srh, 4) + 1) << 4)).cast_signed();
        let mut tlv = [0_u8; 2];
        if bpf_skb_load_bytes(
            skb,
            u64::from(tlv_offset.cast_unsigned()),
            tlv.as_mut_ptr(),
            2,
        )
        .cast_signed()
            != 0
        {
            return 0;
        }
        if tlv[0] == 2 && tlv[1] == 18 {
            let mut egr_addr = [0_u8; 16];
            let e = egr_addr.as_mut_ptr();
            if bpf_skb_load_bytes(
                skb,
                u64::from(tlv_offset.wrapping_add(4).cast_unsigned()),
                e,
                16,
            )
            .cast_signed()
                != 0
            {
                return 0;
            }
            if load64(e, 0).swap_bytes() == 0xfd00000000000000
                && load64(e, 8).swap_bytes() == 0x4
            {
                return 1;
            }
        }
        0
    }

    #[inline(never)]
    fn __encap_srh(context: &SkBuff<BPF_PROG_TYPE_LWT_SEG6LOCAL>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let hi: u64 = 0xfd00000000000000;
        let mut srh_buf = [0_u8; 72];
        let srh = srh_buf.as_mut_ptr();
        store8(srh, 0, 0);
        store8(srh, 1, 8);
        store8(srh, 2, 4);
        store8(srh, 3, 3);
        store8(srh, 4, 3);
        store8(srh, 5, 0);
        store16(srh, 6, 0);
        let mut seg = srh.wrapping_add(8);
        for lo in 0..4_u64 {
            store64(seg, 8, (4 - lo).to_be());
            store64(seg, 0, hi.to_be());
            seg = seg.wrapping_add(16);
        }
        if bpf_lwt_push_encap(skb, 0, srh, 72).cast_signed() != 0 {
            return 2;
        }
        7
    }

    #[inline(never)]
    fn __add_egr_x(
        context: &SkBuff<BPF_PROG_TYPE_LWT_SEG6LOCAL>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let hi: u64 = 0xfc42000000000000;
        let lo: u64 = 0x1;
        let srh = get_srh(packet);
        let new_flags: u8 = 1 << 4;
        let mut addr = [0_u8; 16];
        if srh.is_null() {
            return 2;
        }
        let tlv: [u8; 20] = [
            2, 18, 0, 0, 0xfd, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
            0x0, 0x0, 0x0, 0x0, 0x0, 0x4,
        ];
        let err = add_tlv(
            skb.cast(),
            packet.as_ptr(),
            srh,
            low32((load8(srh, 1) + 1) << 3),
            tlv.as_ptr(),
            20,
        );
        if err != 0 {
            return 2;
        }
        let offset: u32 = 40 + 5;
        let err = bpf_lwt_seg6_store_bytes(
            skb,
            u64::from(offset),
            ptr::from_ref(&new_flags),
            1,
        )
        .cast_signed();
        if err != 0 {
            return 2;
        }
        let a = addr.as_mut_ptr();
        store64(a, 8, lo.to_be());
        store64(a, 0, hi.to_be());
        let err = bpf_lwt_seg6_action(skb, 2, a, 16).cast_signed();
        if err != 0 {
            return 2;
        }
        7
    }

    #[inline(never)]
    fn __pop_egr(
        context: &SkBuff<BPF_PROG_TYPE_LWT_SEG6LOCAL>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let srh = get_srh(packet);
        let new_tag: u16 = 2442_u16.to_be();
        let new_flags: u8 = 0;
        if srh.is_null() {
            return 2;
        }
        if load8(srh, 5) != 1 << 4 {
            return 2;
        }
        if load8(srh, 1) != 11 {
            return 2;
        }
        if has_egr_tlv(skb.cast(), srh) == 0 {
            return 2;
        }
        let err = delete_tlv(
            skb.cast(),
            packet.as_ptr(),
            srh,
            low32(8 + (load8(srh, 4) + 1) * 16),
        );
        if err != 0 {
            return 2;
        }
        let offset: u32 = 40 + 5;
        if bpf_lwt_seg6_store_bytes(
            skb,
            u64::from(offset),
            ptr::from_ref(&new_flags),
            1,
        )
        .cast_signed()
            != 0
        {
            return 2;
        }
        let offset: u32 = 40 + 6;
        if bpf_lwt_seg6_store_bytes(
            skb,
            u64::from(offset),
            ptr::from_ref(&new_tag).cast(),
            2,
        )
        .cast_signed()
            != 0
        {
            return 2;
        }
        0
    }

    #[inline(never)]
    fn __inspect_t(
        context: &SkBuff<BPF_PROG_TYPE_LWT_SEG6LOCAL>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let srh = get_srh(packet);
        let table: i32 = 117;
        if srh.is_null() {
            return 2;
        }
        if load8(srh, 5) != 0 {
            return 2;
        }
        if load16(srh, 6) != u64::from(2442_u16.to_be()) {
            return 2;
        }
        if load8(srh, 1) != 8 {
            return 2;
        }
        let err = bpf_lwt_seg6_action(skb, 3, ptr::from_ref(&table).cast(), 4)
            .cast_signed();
        if err != 0 {
            return 2;
        }
        7
    }

    pending!(
        __add_egr_x,
        __encap_srh,
        __pop_egr,
        __inspect_t,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_l4lb.c:452`, `balancer_ingress`, over the hash map `vip_map`
/// (`MAX_VIPS` 12, the 24-byte `struct vip`: `daddr` 0, `dport` 16, `family`
/// 18, `protocol` 20, to `struct vip_meta`: `flags` 0, `vip_num` 4), the
/// arrays `ch_rings` (`CH_RINGS_SIZE` 24 `__u32`), `reals` (`MAX_REALS` 5
/// of the 20-byte `struct real_definition`: `dst` 0, `flags` 16) and
/// `ctl_array` (`CTL_MAP_SIZE` 16 of `struct ctl_value`, `ifindex` 0) and
/// the per-CPU array `stats` (12 of `struct vip_stats`: `bytes` 0, `pkts`
/// 8): the `tc` program returns `TC_ACT_SHOT` (2) where the 14-byte `struct
/// eth_hdr` passes `data_end` or `eth_proto` is neither `ETH_P_IP` nor
/// `ETH_P_IPV6`, and otherwise `process_packet` at `nh_off` 14 for IPv4 or
/// IPv6. `process_packet` fills the zeroed 40-byte `struct
/// packet_description` (`src` 0, `dst` 16, `ports` 32 with `port16[0]` 32
/// and `port16[1]` 34, `proto` 36, `flags` 37) and the zeroed 44-byte
/// `struct bpf_tunnel_key` (`remote_ipv4` 4, `tunnel_ttl` 21 set to 64): it
/// returns `TC_ACT_SHOT` where the IPv6 or IPv4 header passes `data_end`,
/// for an IPv4 `ihl` other than 5, for `IPPROTO_FRAGMENT` (44) and for a
/// fragment (`frag_off & PCKT_FRAGMENTED`, 65343); for `IPPROTO_ICMPV6`
/// (58) and `IPPROTO_ICMP` (1) it answers the nonnegative action of
/// `parse_icmpv6` and `parse_icmp` (`TC_ACT_SHOT` where the 8-byte ICMP
/// header or the inner IP header passes `data_end` or the inner IPv4 `ihl`
/// differs from 5, `TC_ACT_OK` (0) for a type other than
/// `ICMPV6_PKT_TOOBIG` (2) or `ICMP_DEST_UNREACH` (3) with
/// `ICMP_FRAG_NEEDED` (4), and `TC_ACT_UNSPEC` (-1) after taking the inner
/// protocol, setting `F_ICMP` and swapping the inner addresses into the
/// description) and moves `off` past `IPV6_PLUS_ICMP_HDR` (48) or
/// `IPV4_PLUS_ICMP_HDR` (28), and otherwise copies the addresses; it parses
/// the 20-byte TCP header (`F_SYN_SET` for `syn`) or the 8-byte UDP header
/// into the ports (swapped for `F_ICMP`), returning `TC_ACT_SHOT` where it
/// passes `data_end` or for another protocol; it looks the VIP up (again
/// with `dport` 0, clearing `port16[1]`, returning `TC_ACT_SHOT` where both
/// fail), clears `port16[0]` for `F_HASH_NO_SRC_PORT`, picks the real in
/// `get_packet_dst` (`get_packet_hash`, the kernel `jhash` and
/// `jhash_2words` over the source and the ports with `CH_RINGS_SIZE`,
/// modulo `RING_SIZE` 2, plus `RING_SIZE * vip_num`, through `ch_rings` into
/// `reals`), reads the interface of `ctl_array` at 2 for an `F_IPV6` real
/// (with `BPF_F_TUNINFO_IPV6` 1 and the 16-byte `remote_ipv6`) and at 1
/// otherwise, returning `TC_ACT_SHOT` for a null lookup, counts the packet
/// and `pkt_bytes` in `stats` at `vip_num`, sets the tunnel key through
/// `bpf_skb_set_tunnel_key(skb, &tkey, sizeof(tkey), tun_flag)`, stores
/// `remote_ipv4` over the first 4 bytes of the Ethernet header at
/// `skb->data` and returns `bpf_redirect(ifindex, 0)`.
/// `prog_tests/l4lb_all.c` (`l4lb_inline`) states `CHECK_FAIL(err)` on
/// `bpf_prog_test_load("test_l4lb.bpf.o", BPF_PROG_TYPE_SCHED_CLS, ...)`:
/// the kernel loads the program.
const _: () = {
    static VIP_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 24, 8, 12, 0);
    static CH_RINGS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 24, 0);
    static REALS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 20, 5, 0);
    static STATS: BpfMap = BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 16, 12, 0);
    static CTL_ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 16, 0);

    #[inline(always)]
    fn rol32(word: u32, shift: u32) -> u32 {
        (word << shift) | (word >> (shift.wrapping_neg() & 31))
    }

    #[inline(always)]
    fn jhash_mix(a: &mut u32, b: &mut u32, c: &mut u32) {
        *a = a.wrapping_sub(*c);
        *a ^= rol32(*c, 4);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= rol32(*a, 6);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= rol32(*b, 8);
        *b = b.wrapping_add(*a);
        *a = a.wrapping_sub(*c);
        *a ^= rol32(*c, 16);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= rol32(*a, 19);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= rol32(*b, 4);
        *b = b.wrapping_add(*a);
    }

    #[inline(always)]
    fn jhash_final(a: &mut u32, b: &mut u32, c: &mut u32) {
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 14));
        *a ^= *c;
        *a = a.wrapping_sub(rol32(*c, 11));
        *b ^= *a;
        *b = b.wrapping_sub(rol32(*a, 25));
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 16));
        *a ^= *c;
        *a = a.wrapping_sub(rol32(*c, 4));
        *b ^= *a;
        *b = b.wrapping_sub(rol32(*a, 14));
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 24));
    }

    #[inline(always)]
    fn jhash(key: *const u8, mut length: u32, initval: u32) -> u32 {
        let mut k = key;
        let mut a = 0xdeadbeef_u32.wrapping_add(length).wrapping_add(initval);
        let mut b = a;
        let mut c = a;
        while length > 12 {
            a = a.wrapping_add(low32(load32(k, 0)));
            b = b.wrapping_add(low32(load32(k, 4)));
            c = c.wrapping_add(low32(load32(k, 8)));
            jhash_mix(&mut a, &mut b, &mut c);
            length -= 12;
            k = k.wrapping_add(12);
        }
        let byte = |i: isize| low32(load8(k, i));
        if length >= 12 {
            c = c.wrapping_add(byte(11) << 24);
        }
        if length >= 11 {
            c = c.wrapping_add(byte(10) << 16);
        }
        if length >= 10 {
            c = c.wrapping_add(byte(9) << 8);
        }
        if length >= 9 {
            c = c.wrapping_add(byte(8));
        }
        if length >= 8 {
            b = b.wrapping_add(byte(7) << 24);
        }
        if length >= 7 {
            b = b.wrapping_add(byte(6) << 16);
        }
        if length >= 6 {
            b = b.wrapping_add(byte(5) << 8);
        }
        if length >= 5 {
            b = b.wrapping_add(byte(4));
        }
        if length >= 4 {
            a = a.wrapping_add(byte(3) << 24);
        }
        if length >= 3 {
            a = a.wrapping_add(byte(2) << 16);
        }
        if length >= 2 {
            a = a.wrapping_add(byte(1) << 8);
        }
        if length >= 1 {
            a = a.wrapping_add(byte(0));
            jhash_final(&mut a, &mut b, &mut c);
        }
        c
    }

    #[inline(always)]
    fn __jhash_nwords(mut a: u32, mut b: u32, mut c: u32, initval: u32) -> u32 {
        a = a.wrapping_add(initval);
        b = b.wrapping_add(initval);
        c = c.wrapping_add(initval);
        jhash_final(&mut a, &mut b, &mut c);
        c
    }

    #[inline(always)]
    fn jhash_2words(a: u32, b: u32, initval: u32) -> u32 {
        __jhash_nwords(
            a,
            b,
            0,
            initval.wrapping_add(0xdeadbeef).wrapping_add(2 << 2),
        )
    }

    #[inline(always)]
    fn get_packet_hash(pckt: *const u8, ipv6: bool) -> u32 {
        if ipv6 {
            jhash_2words(jhash(pckt, 16, 12), low32(load32(pckt, 32)), 24)
        } else {
            jhash_2words(low32(load32(pckt, 0)), low32(load32(pckt, 32)), 24)
        }
    }

    #[inline(always)]
    fn get_packet_dst(
        real: &mut *const u8,
        pckt: *const u8,
        vip_info: *const u8,
        is_ipv6: bool,
    ) -> bool {
        let hash = get_packet_hash(pckt, is_ipv6) % 2;
        let mut key = 2_u32
            .wrapping_mul(low32(load32(vip_info, 4)))
            .wrapping_add(hash);
        let real_pos = bpf_map_lookup_elem(
            &raw const CH_RINGS,
            ptr::from_ref(&key).cast(),
        );
        if real_pos.is_null() {
            return false;
        }
        key = low32(load32(real_pos, 0));
        *real =
            bpf_map_lookup_elem(&raw const REALS, ptr::from_ref(&key).cast());
        if real.is_null() {
            return false;
        }
        true
    }

    #[inline(always)]
    fn parse_icmpv6(
        data: *const u8,
        data_end: *const u8,
        mut off: u64,
        pckt: *mut u8,
    ) -> i32 {
        let icmp_hdr = data.wrapping_add(offset(off));
        if icmp_hdr.wrapping_add(8) > data_end {
            return 2;
        }
        if load8(icmp_hdr, 0) != 2 {
            return 0;
        }
        off += 8;
        let ip6h = data.wrapping_add(offset(off));
        if ip6h.wrapping_add(40) > data_end {
            return 2;
        }
        store8(pckt, 36, load8(ip6h, 6));
        store8(pckt, 37, load8(pckt, 37) | 1);
        for i in 0..4_isize {
            store32(pckt, 4 * i, load32(ip6h, 24 + 4 * i));
            store32(pckt, 16 + 4 * i, load32(ip6h, 8 + 4 * i));
        }
        -1
    }

    #[inline(always)]
    fn parse_icmp(
        data: *const u8,
        data_end: *const u8,
        mut off: u64,
        pckt: *mut u8,
    ) -> i32 {
        let icmp_hdr = data.wrapping_add(offset(off));
        if icmp_hdr.wrapping_add(8) > data_end {
            return 2;
        }
        if load8(icmp_hdr, 0) != 3 || load8(icmp_hdr, 1) != 4 {
            return 0;
        }
        off += 8;
        let iph = data.wrapping_add(offset(off));
        if iph.wrapping_add(20) > data_end {
            return 2;
        }
        if load8(iph, 0) & 0xf != 5 {
            return 2;
        }
        store8(pckt, 36, load8(iph, 9));
        store8(pckt, 37, load8(pckt, 37) | 1);
        store32(pckt, 0, load32(iph, 16));
        store32(pckt, 16, load32(iph, 12));
        -1
    }

    #[inline(always)]
    fn parse_udp(
        data: *const u8,
        off: u64,
        data_end: *const u8,
        pckt: *mut u8,
    ) -> bool {
        let udp = data.wrapping_add(offset(off));
        if udp.wrapping_add(8) > data_end {
            return false;
        }
        if load8(pckt, 37) & 1 == 0 {
            store16(pckt, 32, load16(udp, 0));
            store16(pckt, 34, load16(udp, 2));
        } else {
            store16(pckt, 32, load16(udp, 2));
            store16(pckt, 34, load16(udp, 0));
        }
        true
    }

    #[inline(always)]
    fn parse_tcp(
        data: *const u8,
        off: u64,
        data_end: *const u8,
        pckt: *mut u8,
    ) -> bool {
        let tcp = data.wrapping_add(offset(off));
        if tcp.wrapping_add(20) > data_end {
            return false;
        }
        if (load8(tcp, 13) >> 1) & 1 != 0 {
            store8(pckt, 37, load8(pckt, 37) | 2);
        }
        if load8(pckt, 37) & 1 == 0 {
            store16(pckt, 32, load16(tcp, 0));
            store16(pckt, 34, load16(tcp, 2));
        } else {
            store16(pckt, 32, load16(tcp, 2));
            store16(pckt, 34, load16(tcp, 0));
        }
        true
    }

    #[inline(always)]
    fn process_packet(
        data: *const u8,
        mut off: u64,
        data_end: *const u8,
        is_ipv6: bool,
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        pkt_start: *mut u8,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let mut pckt_buf = [0_u8; 40];
        let pckt = pckt_buf.as_mut_ptr();
        let eth = pkt_start;
        let mut tkey_buf = [0_u8; 44];
        let tkey = tkey_buf.as_mut_ptr();
        let mut dst: *const u8 = ptr::null();
        let v4_intf_pos: u32 = 1;
        let v6_intf_pos: u32 = 2;
        let mut vip_buf = [0_u8; 24];
        let vip = vip_buf.as_mut_ptr();
        let mut tun_flag: i32 = 0;
        let pkt_bytes: u16;
        let ifindex: u32;
        store8(tkey, 21, 64);
        if is_ipv6 {
            let ip6h = data.wrapping_add(offset(off));
            if ip6h.wrapping_add(40) > data_end {
                return 2;
            }
            let iph_len: u64 = 40;
            let protocol = load8(ip6h, 6);
            store8(pckt, 36, protocol);
            pkt_bytes = low16(load16(ip6h, 4)).swap_bytes();
            off += iph_len;
            if protocol == 44 {
                return 2;
            } else if protocol == 58 {
                let action = parse_icmpv6(data, data_end, off, pckt);
                if action >= 0 {
                    return action;
                }
                off += 48;
            } else {
                for i in 0..4_isize {
                    store32(pckt, 4 * i, load32(ip6h, 8 + 4 * i));
                    store32(pckt, 16 + 4 * i, load32(ip6h, 24 + 4 * i));
                }
            }
        } else {
            let iph = data.wrapping_add(offset(off));
            if iph.wrapping_add(20) > data_end {
                return 2;
            }
            if load8(iph, 0) & 0xf != 5 {
                return 2;
            }
            let protocol = load8(iph, 9);
            store8(pckt, 36, protocol);
            pkt_bytes = low16(load16(iph, 2)).swap_bytes();
            off += 20;
            if load16(iph, 6) & 65343 != 0 {
                return 2;
            }
            if protocol == 1 {
                let action = parse_icmp(data, data_end, off, pckt);
                if action >= 0 {
                    return action;
                }
                off += 28;
            } else {
                store32(pckt, 0, load32(iph, 12));
                store32(pckt, 16, load32(iph, 16));
            }
        }
        let protocol = load8(pckt, 36);
        if protocol == 6 {
            if !parse_tcp(data, off, data_end, pckt) {
                return 2;
            }
        } else if protocol == 17 {
            if !parse_udp(data, off, data_end, pckt) {
                return 2;
            }
        } else {
            return 2;
        }
        if is_ipv6 {
            for i in 0..4_isize {
                store32(vip, 4 * i, load32(pckt, 16 + 4 * i));
            }
        } else {
            store32(vip, 0, load32(pckt, 16));
        }
        store16(vip, 16, load16(pckt, 34));
        store8(vip, 20, load8(pckt, 36));
        let mut vip_info = bpf_map_lookup_elem(&raw const VIP_MAP, vip);
        if vip_info.is_null() {
            store16(vip, 16, 0);
            vip_info = bpf_map_lookup_elem(&raw const VIP_MAP, vip);
            if vip_info.is_null() {
                return 2;
            }
            store16(pckt, 34, 0);
        }
        if load32(vip_info, 0) & 1 != 0 {
            store16(pckt, 32, 0);
        }
        if !get_packet_dst(&mut dst, pckt, vip_info, is_ipv6) {
            return 2;
        }
        if load8(dst, 16) & 1 != 0 {
            let cval = bpf_map_lookup_elem(
                &raw const CTL_ARRAY,
                ptr::from_ref(&v6_intf_pos).cast(),
            );
            if cval.is_null() {
                return 2;
            }
            ifindex = low32(load32(cval, 0));
            for i in 0..4_isize {
                store32(tkey, 4 + 4 * i, load32(dst, 4 * i));
            }
            tun_flag = 1;
        } else {
            let cval = bpf_map_lookup_elem(
                &raw const CTL_ARRAY,
                ptr::from_ref(&v4_intf_pos).cast(),
            );
            if cval.is_null() {
                return 2;
            }
            ifindex = low32(load32(cval, 0));
            store32(tkey, 4, load32(dst, 0));
        }
        let vip_num = low32(load32(vip_info, 4));
        let data_stats = bpf_map_lookup_elem(
            &raw const STATS,
            ptr::from_ref(&vip_num).cast(),
        );
        if data_stats.is_null() {
            return 2;
        }
        store64(data_stats, 8, load64(data_stats, 8).wrapping_add(1));
        store64(
            data_stats,
            0,
            load64(data_stats, 0).wrapping_add(u64::from(pkt_bytes)),
        );
        bpf_skb_set_tunnel_key(
            skb,
            tkey,
            44,
            i64::from(tun_flag).cast_unsigned(),
        );
        store32(eth, 0, load32(tkey, 4));
        low32(bpf_redirect(u64::from(ifindex), 0)).cast_signed()
    }

    #[inline(never)]
    fn balancer_ingress(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_mut_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let eth = data;
        let nh_off: u32 = 14;
        if data.wrapping_add(14) > data_end {
            return 2;
        }
        let eth_proto = low32(load16(eth, 12));
        let r0 = if eth_proto == u32::from(0x0800_u16.to_be()) {
            process_packet(
                data,
                u64::from(nh_off),
                data_end,
                false,
                skb.cast(),
                data,
            )
        } else if eth_proto == u32::from(0x86DD_u16.to_be()) {
            process_packet(
                data,
                u64::from(nh_off),
                data_end,
                true,
                skb.cast(),
                data,
            )
        } else {
            return 2;
        };
        i64::from(r0).cast_unsigned()
    }

    pending!(balancer_ingress => [LinuxSafe, XDP]);
};

/// `progs/test_l4lb_noinline.c:451`, `balancer_ingress`, the program of
/// `progs/test_l4lb.c` over the same maps with `jhash`, `__jhash_nwords`,
/// `jhash_2words`, `get_packet_hash`, `get_packet_dst`, `parse_icmpv6`,
/// `parse_icmp`, `parse_udp`, `parse_tcp` and `process_packet` kept as
/// `static __noinline` local functions, and `get_packet_dst` answering false
/// for a hash other than `0x358459b7` (the `jhash` of the IPv4 packet) and
/// `0x2f4bc6bb` (of the IPv6 packet) before its lookups, its key taking
/// `hash % RING_SIZE`. `prog_tests/l4lb_all.c` (`l4lb_noinline`) states
/// `CHECK_FAIL(err)` on `bpf_prog_test_load("test_l4lb_noinline.bpf.o",
/// BPF_PROG_TYPE_SCHED_CLS, ...)`: the kernel loads the program.
const _: () = {
    static VIP_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 24, 8, 12, 0);
    static CH_RINGS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 24, 0);
    static REALS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 20, 5, 0);
    static STATS: BpfMap = BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 16, 12, 0);
    static CTL_ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 16, 0);

    #[inline(always)]
    fn rol32(word: u32, shift: u32) -> u32 {
        (word << shift) | (word >> (shift.wrapping_neg() & 31))
    }

    #[inline(always)]
    fn jhash_mix(a: &mut u32, b: &mut u32, c: &mut u32) {
        *a = a.wrapping_sub(*c);
        *a ^= rol32(*c, 4);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= rol32(*a, 6);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= rol32(*b, 8);
        *b = b.wrapping_add(*a);
        *a = a.wrapping_sub(*c);
        *a ^= rol32(*c, 16);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= rol32(*a, 19);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= rol32(*b, 4);
        *b = b.wrapping_add(*a);
    }

    #[inline(always)]
    fn jhash_final(a: &mut u32, b: &mut u32, c: &mut u32) {
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 14));
        *a ^= *c;
        *a = a.wrapping_sub(rol32(*c, 11));
        *b ^= *a;
        *b = b.wrapping_sub(rol32(*a, 25));
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 16));
        *a ^= *c;
        *a = a.wrapping_sub(rol32(*c, 4));
        *b ^= *a;
        *b = b.wrapping_sub(rol32(*a, 14));
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 24));
    }

    #[inline(never)]
    fn jhash(key: *const u8, mut length: u32, initval: u32) -> u32 {
        let mut k = key;
        let mut a = 0xdeadbeef_u32.wrapping_add(length).wrapping_add(initval);
        let mut b = a;
        let mut c = a;
        while length > 12 {
            a = a.wrapping_add(low32(load32(k, 0)));
            b = b.wrapping_add(low32(load32(k, 4)));
            c = c.wrapping_add(low32(load32(k, 8)));
            jhash_mix(&mut a, &mut b, &mut c);
            length -= 12;
            k = k.wrapping_add(12);
        }
        let byte = |i: isize| low32(load8(k, i));
        if length >= 12 {
            c = c.wrapping_add(byte(11) << 24);
        }
        if length >= 11 {
            c = c.wrapping_add(byte(10) << 16);
        }
        if length >= 10 {
            c = c.wrapping_add(byte(9) << 8);
        }
        if length >= 9 {
            c = c.wrapping_add(byte(8));
        }
        if length >= 8 {
            b = b.wrapping_add(byte(7) << 24);
        }
        if length >= 7 {
            b = b.wrapping_add(byte(6) << 16);
        }
        if length >= 6 {
            b = b.wrapping_add(byte(5) << 8);
        }
        if length >= 5 {
            b = b.wrapping_add(byte(4));
        }
        if length >= 4 {
            a = a.wrapping_add(byte(3) << 24);
        }
        if length >= 3 {
            a = a.wrapping_add(byte(2) << 16);
        }
        if length >= 2 {
            a = a.wrapping_add(byte(1) << 8);
        }
        if length >= 1 {
            a = a.wrapping_add(byte(0));
            jhash_final(&mut a, &mut b, &mut c);
        }
        c
    }

    #[inline(never)]
    fn __jhash_nwords(mut a: u32, mut b: u32, mut c: u32, initval: u32) -> u32 {
        a = a.wrapping_add(initval);
        b = b.wrapping_add(initval);
        c = c.wrapping_add(initval);
        jhash_final(&mut a, &mut b, &mut c);
        c
    }

    #[inline(never)]
    fn jhash_2words(a: u32, b: u32, initval: u32) -> u32 {
        __jhash_nwords(
            a,
            b,
            0,
            initval.wrapping_add(0xdeadbeef).wrapping_add(2 << 2),
        )
    }

    #[inline(never)]
    fn get_packet_hash(pckt: *const u8, ipv6: bool) -> u32 {
        if ipv6 {
            jhash_2words(jhash(pckt, 16, 12), low32(load32(pckt, 32)), 24)
        } else {
            jhash_2words(low32(load32(pckt, 0)), low32(load32(pckt, 32)), 24)
        }
    }

    #[inline(never)]
    fn get_packet_dst(
        real: &mut *const u8,
        pckt: *const u8,
        vip_info: *const u8,
        is_ipv6: bool,
    ) -> bool {
        let hash = get_packet_hash(pckt, is_ipv6);
        let mut key = 2_u32
            .wrapping_mul(low32(load32(vip_info, 4)))
            .wrapping_add(hash % 2);
        if hash != 0x358459b7 && hash != 0x2f4bc6bb {
            return false;
        }
        let real_pos = bpf_map_lookup_elem(
            &raw const CH_RINGS,
            ptr::from_ref(&key).cast(),
        );
        if real_pos.is_null() {
            return false;
        }
        key = low32(load32(real_pos, 0));
        *real =
            bpf_map_lookup_elem(&raw const REALS, ptr::from_ref(&key).cast());
        if real.is_null() {
            return false;
        }
        true
    }

    #[inline(never)]
    fn parse_icmpv6(
        data: *const u8,
        data_end: *const u8,
        mut off: u64,
        pckt: *mut u8,
    ) -> i32 {
        let icmp_hdr = data.wrapping_add(offset(off));
        if icmp_hdr.wrapping_add(8) > data_end {
            return 2;
        }
        if load8(icmp_hdr, 0) != 2 {
            return 0;
        }
        off += 8;
        let ip6h = data.wrapping_add(offset(off));
        if ip6h.wrapping_add(40) > data_end {
            return 2;
        }
        store8(pckt, 36, load8(ip6h, 6));
        store8(pckt, 37, load8(pckt, 37) | 1);
        for i in 0..4_isize {
            store32(pckt, 4 * i, load32(ip6h, 24 + 4 * i));
            store32(pckt, 16 + 4 * i, load32(ip6h, 8 + 4 * i));
        }
        -1
    }

    #[inline(never)]
    fn parse_icmp(
        data: *const u8,
        data_end: *const u8,
        mut off: u64,
        pckt: *mut u8,
    ) -> i32 {
        let icmp_hdr = data.wrapping_add(offset(off));
        if icmp_hdr.wrapping_add(8) > data_end {
            return 2;
        }
        if load8(icmp_hdr, 0) != 3 || load8(icmp_hdr, 1) != 4 {
            return 0;
        }
        off += 8;
        let iph = data.wrapping_add(offset(off));
        if iph.wrapping_add(20) > data_end {
            return 2;
        }
        if load8(iph, 0) & 0xf != 5 {
            return 2;
        }
        store8(pckt, 36, load8(iph, 9));
        store8(pckt, 37, load8(pckt, 37) | 1);
        store32(pckt, 0, load32(iph, 16));
        store32(pckt, 16, load32(iph, 12));
        -1
    }

    #[inline(never)]
    fn parse_udp(
        data: *const u8,
        off: u64,
        data_end: *const u8,
        pckt: *mut u8,
    ) -> bool {
        let udp = data.wrapping_add(offset(off));
        if udp.wrapping_add(8) > data_end {
            return false;
        }
        if load8(pckt, 37) & 1 == 0 {
            store16(pckt, 32, load16(udp, 0));
            store16(pckt, 34, load16(udp, 2));
        } else {
            store16(pckt, 32, load16(udp, 2));
            store16(pckt, 34, load16(udp, 0));
        }
        true
    }

    #[inline(never)]
    fn parse_tcp(
        data: *const u8,
        off: u64,
        data_end: *const u8,
        pckt: *mut u8,
    ) -> bool {
        let tcp = data.wrapping_add(offset(off));
        if tcp.wrapping_add(20) > data_end {
            return false;
        }
        if (load8(tcp, 13) >> 1) & 1 != 0 {
            store8(pckt, 37, load8(pckt, 37) | 2);
        }
        if load8(pckt, 37) & 1 == 0 {
            store16(pckt, 32, load16(tcp, 0));
            store16(pckt, 34, load16(tcp, 2));
        } else {
            store16(pckt, 32, load16(tcp, 2));
            store16(pckt, 34, load16(tcp, 0));
        }
        true
    }

    #[inline(never)]
    fn process_packet(
        data: *const u8,
        mut off: u64,
        data_end: *const u8,
        is_ipv6: bool,
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        pkt_start: *mut u8,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let mut pckt_buf = [0_u8; 40];
        let pckt = pckt_buf.as_mut_ptr();
        let eth = pkt_start;
        let mut tkey_buf = [0_u8; 44];
        let tkey = tkey_buf.as_mut_ptr();
        let mut dst: *const u8 = ptr::null();
        let v4_intf_pos: u32 = 1;
        let v6_intf_pos: u32 = 2;
        let mut vip_buf = [0_u8; 24];
        let vip = vip_buf.as_mut_ptr();
        let mut tun_flag: i32 = 0;
        let pkt_bytes: u16;
        let ifindex: u32;
        store8(tkey, 21, 64);
        if is_ipv6 {
            let ip6h = data.wrapping_add(offset(off));
            if ip6h.wrapping_add(40) > data_end {
                return 2;
            }
            let iph_len: u64 = 40;
            let protocol = load8(ip6h, 6);
            store8(pckt, 36, protocol);
            pkt_bytes = low16(load16(ip6h, 4)).swap_bytes();
            off += iph_len;
            if protocol == 44 {
                return 2;
            } else if protocol == 58 {
                let action = parse_icmpv6(data, data_end, off, pckt);
                if action >= 0 {
                    return action;
                }
                off += 48;
            } else {
                for i in 0..4_isize {
                    store32(pckt, 4 * i, load32(ip6h, 8 + 4 * i));
                    store32(pckt, 16 + 4 * i, load32(ip6h, 24 + 4 * i));
                }
            }
        } else {
            let iph = data.wrapping_add(offset(off));
            if iph.wrapping_add(20) > data_end {
                return 2;
            }
            if load8(iph, 0) & 0xf != 5 {
                return 2;
            }
            let protocol = load8(iph, 9);
            store8(pckt, 36, protocol);
            pkt_bytes = low16(load16(iph, 2)).swap_bytes();
            off += 20;
            if load16(iph, 6) & 65343 != 0 {
                return 2;
            }
            if protocol == 1 {
                let action = parse_icmp(data, data_end, off, pckt);
                if action >= 0 {
                    return action;
                }
                off += 28;
            } else {
                store32(pckt, 0, load32(iph, 12));
                store32(pckt, 16, load32(iph, 16));
            }
        }
        let protocol = load8(pckt, 36);
        if protocol == 6 {
            if !parse_tcp(data, off, data_end, pckt) {
                return 2;
            }
        } else if protocol == 17 {
            if !parse_udp(data, off, data_end, pckt) {
                return 2;
            }
        } else {
            return 2;
        }
        if is_ipv6 {
            for i in 0..4_isize {
                store32(vip, 4 * i, load32(pckt, 16 + 4 * i));
            }
        } else {
            store32(vip, 0, load32(pckt, 16));
        }
        store16(vip, 16, load16(pckt, 34));
        store8(vip, 20, load8(pckt, 36));
        let mut vip_info = bpf_map_lookup_elem(&raw const VIP_MAP, vip);
        if vip_info.is_null() {
            store16(vip, 16, 0);
            vip_info = bpf_map_lookup_elem(&raw const VIP_MAP, vip);
            if vip_info.is_null() {
                return 2;
            }
            store16(pckt, 34, 0);
        }
        if load32(vip_info, 0) & 1 != 0 {
            store16(pckt, 32, 0);
        }
        if !get_packet_dst(&mut dst, pckt, vip_info, is_ipv6) {
            return 2;
        }
        if load8(dst, 16) & 1 != 0 {
            let cval = bpf_map_lookup_elem(
                &raw const CTL_ARRAY,
                ptr::from_ref(&v6_intf_pos).cast(),
            );
            if cval.is_null() {
                return 2;
            }
            ifindex = low32(load32(cval, 0));
            for i in 0..4_isize {
                store32(tkey, 4 + 4 * i, load32(dst, 4 * i));
            }
            tun_flag = 1;
        } else {
            let cval = bpf_map_lookup_elem(
                &raw const CTL_ARRAY,
                ptr::from_ref(&v4_intf_pos).cast(),
            );
            if cval.is_null() {
                return 2;
            }
            ifindex = low32(load32(cval, 0));
            store32(tkey, 4, load32(dst, 0));
        }
        let vip_num = low32(load32(vip_info, 4));
        let data_stats = bpf_map_lookup_elem(
            &raw const STATS,
            ptr::from_ref(&vip_num).cast(),
        );
        if data_stats.is_null() {
            return 2;
        }
        store64(data_stats, 8, load64(data_stats, 8).wrapping_add(1));
        store64(
            data_stats,
            0,
            load64(data_stats, 0).wrapping_add(u64::from(pkt_bytes)),
        );
        bpf_skb_set_tunnel_key(
            skb,
            tkey,
            44,
            i64::from(tun_flag).cast_unsigned(),
        );
        store32(eth, 0, load32(tkey, 4));
        low32(bpf_redirect(u64::from(ifindex), 0)).cast_signed()
    }

    #[inline(never)]
    fn balancer_ingress(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_mut_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let eth = data;
        let nh_off: u32 = 14;
        if data.wrapping_add(14) > data_end {
            return 2;
        }
        let eth_proto = low32(load16(eth, 12));
        let r0 = if eth_proto == u32::from(0x0800_u16.to_be()) {
            process_packet(
                data,
                u64::from(nh_off),
                data_end,
                false,
                skb.cast(),
                data,
            )
        } else if eth_proto == u32::from(0x86DD_u16.to_be()) {
            process_packet(
                data,
                u64::from(nh_off),
                data_end,
                true,
                skb.cast(),
                data,
            )
        } else {
            return 2;
        };
        i64::from(r0).cast_unsigned()
    }

    pending!(balancer_ingress => [LinuxSafe, XDP]);
};

/// `progs/test_l4lb_noinline_dynptr.c:458`, `balancer_ingress`, the program
/// of `progs/test_l4lb_noinline.c` over the same maps with every packet
/// access read through the skb dynptr `ptr` (`bpf_dynptr_from_skb(ctx, 0,
/// &ptr)`): the Ethernet header through the read-write
/// `bpf_dynptr_slice_rdwr` into the zeroed 14-byte `buffer` (`TC_ACT_SHOT`
/// for a null slice), the IP headers through `bpf_dynptr_slice` into zeroed
/// buffers of `sizeof(struct ipv6hdr)` and `sizeof(struct iphdr)` (a null
/// slice or an IPv4 `ihl` other than 5 answering `TC_ACT_SHOT`), the ICMP
/// headers and their inner headers into zeroed buffers of the IP header
/// size, and the TCP and UDP headers into zeroed buffers of their size
/// (false for a null slice); `process_packet` takes the dynptr and the
/// Ethernet slice and stores `remote_ipv4` through the slice, and the
/// program writes `buffer` back through `bpf_dynptr_write(&ptr, 0, buffer,
/// sizeof(buffer), 0)` where the slice answers the buffer, then returns the
/// action. `prog_tests/l4lb_all.c` (`l4lb_noinline_dynptr`) states
/// `CHECK_FAIL(err)` on `bpf_prog_test_load("test_l4lb_noinline_dynptr.bpf.o",
/// BPF_PROG_TYPE_SCHED_CLS, ...)`: the kernel loads the program.
const _: () = {
    static VIP_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 24, 8, 12, 0);
    static CH_RINGS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 24, 0);
    static REALS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 20, 5, 0);
    static STATS: BpfMap = BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 16, 12, 0);
    static CTL_ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 16, 0);

    #[inline(always)]
    fn rol32(word: u32, shift: u32) -> u32 {
        (word << shift) | (word >> (shift.wrapping_neg() & 31))
    }

    #[inline(always)]
    fn jhash_mix(a: &mut u32, b: &mut u32, c: &mut u32) {
        *a = a.wrapping_sub(*c);
        *a ^= rol32(*c, 4);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= rol32(*a, 6);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= rol32(*b, 8);
        *b = b.wrapping_add(*a);
        *a = a.wrapping_sub(*c);
        *a ^= rol32(*c, 16);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= rol32(*a, 19);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= rol32(*b, 4);
        *b = b.wrapping_add(*a);
    }

    #[inline(always)]
    fn jhash_final(a: &mut u32, b: &mut u32, c: &mut u32) {
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 14));
        *a ^= *c;
        *a = a.wrapping_sub(rol32(*c, 11));
        *b ^= *a;
        *b = b.wrapping_sub(rol32(*a, 25));
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 16));
        *a ^= *c;
        *a = a.wrapping_sub(rol32(*c, 4));
        *b ^= *a;
        *b = b.wrapping_sub(rol32(*a, 14));
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 24));
    }

    #[inline(never)]
    fn jhash(key: *const u8, mut length: u32, initval: u32) -> u32 {
        let mut k = key;
        let mut a = 0xdeadbeef_u32.wrapping_add(length).wrapping_add(initval);
        let mut b = a;
        let mut c = a;
        while length > 12 {
            a = a.wrapping_add(low32(load32(k, 0)));
            b = b.wrapping_add(low32(load32(k, 4)));
            c = c.wrapping_add(low32(load32(k, 8)));
            jhash_mix(&mut a, &mut b, &mut c);
            length -= 12;
            k = k.wrapping_add(12);
        }
        let byte = |i: isize| low32(load8(k, i));
        if length >= 12 {
            c = c.wrapping_add(byte(11) << 24);
        }
        if length >= 11 {
            c = c.wrapping_add(byte(10) << 16);
        }
        if length >= 10 {
            c = c.wrapping_add(byte(9) << 8);
        }
        if length >= 9 {
            c = c.wrapping_add(byte(8));
        }
        if length >= 8 {
            b = b.wrapping_add(byte(7) << 24);
        }
        if length >= 7 {
            b = b.wrapping_add(byte(6) << 16);
        }
        if length >= 6 {
            b = b.wrapping_add(byte(5) << 8);
        }
        if length >= 5 {
            b = b.wrapping_add(byte(4));
        }
        if length >= 4 {
            a = a.wrapping_add(byte(3) << 24);
        }
        if length >= 3 {
            a = a.wrapping_add(byte(2) << 16);
        }
        if length >= 2 {
            a = a.wrapping_add(byte(1) << 8);
        }
        if length >= 1 {
            a = a.wrapping_add(byte(0));
            jhash_final(&mut a, &mut b, &mut c);
        }
        c
    }

    #[inline(never)]
    fn __jhash_nwords(mut a: u32, mut b: u32, mut c: u32, initval: u32) -> u32 {
        a = a.wrapping_add(initval);
        b = b.wrapping_add(initval);
        c = c.wrapping_add(initval);
        jhash_final(&mut a, &mut b, &mut c);
        c
    }

    #[inline(never)]
    fn jhash_2words(a: u32, b: u32, initval: u32) -> u32 {
        __jhash_nwords(
            a,
            b,
            0,
            initval.wrapping_add(0xdeadbeef).wrapping_add(2 << 2),
        )
    }

    #[inline(never)]
    fn get_packet_hash(pckt: *const u8, ipv6: bool) -> u32 {
        if ipv6 {
            jhash_2words(jhash(pckt, 16, 12), low32(load32(pckt, 32)), 24)
        } else {
            jhash_2words(low32(load32(pckt, 0)), low32(load32(pckt, 32)), 24)
        }
    }

    #[inline(never)]
    fn get_packet_dst(
        real: &mut *const u8,
        pckt: *const u8,
        vip_info: *const u8,
        is_ipv6: bool,
    ) -> bool {
        let hash = get_packet_hash(pckt, is_ipv6);
        let mut key = 2_u32
            .wrapping_mul(low32(load32(vip_info, 4)))
            .wrapping_add(hash % 2);
        if hash != 0x358459b7 && hash != 0x2f4bc6bb {
            return false;
        }
        let real_pos = bpf_map_lookup_elem(
            &raw const CH_RINGS,
            ptr::from_ref(&key).cast(),
        );
        if real_pos.is_null() {
            return false;
        }
        key = low32(load32(real_pos, 0));
        *real =
            bpf_map_lookup_elem(&raw const REALS, ptr::from_ref(&key).cast());
        if real.is_null() {
            return false;
        }
        true
    }

    #[inline(never)]
    fn parse_icmpv6(skb_ptr: *const u8, mut off: u64, pckt: *mut u8) -> i32 {
        let mut buffer = [0_u8; 40];
        let icmp_hdr = bpf_dynptr_slice(skb_ptr, off, buffer.as_mut_ptr(), 40);
        if icmp_hdr.is_null() {
            return 2;
        }
        if load8(icmp_hdr, 0) != 2 {
            return 0;
        }
        off += 8;
        let ip6h = bpf_dynptr_slice(skb_ptr, off, buffer.as_mut_ptr(), 40);
        if ip6h.is_null() {
            return 2;
        }
        store8(pckt, 36, load8(ip6h, 6));
        store8(pckt, 37, load8(pckt, 37) | 1);
        for i in 0..4_isize {
            store32(pckt, 4 * i, load32(ip6h, 24 + 4 * i));
            store32(pckt, 16 + 4 * i, load32(ip6h, 8 + 4 * i));
        }
        -1
    }

    #[inline(never)]
    fn parse_icmp(skb_ptr: *const u8, mut off: u64, pckt: *mut u8) -> i32 {
        let mut buffer_icmp = [0_u8; 20];
        let mut buffer_ip = [0_u8; 20];
        let icmp_hdr =
            bpf_dynptr_slice(skb_ptr, off, buffer_icmp.as_mut_ptr(), 20);
        if icmp_hdr.is_null() {
            return 2;
        }
        if load8(icmp_hdr, 0) != 3 || load8(icmp_hdr, 1) != 4 {
            return 0;
        }
        off += 8;
        let iph = bpf_dynptr_slice(skb_ptr, off, buffer_ip.as_mut_ptr(), 20);
        if iph.is_null() || load8(iph, 0) & 0xf != 5 {
            return 2;
        }
        store8(pckt, 36, load8(iph, 9));
        store8(pckt, 37, load8(pckt, 37) | 1);
        store32(pckt, 0, load32(iph, 16));
        store32(pckt, 16, load32(iph, 12));
        -1
    }

    #[inline(never)]
    fn parse_udp(skb_ptr: *const u8, off: u64, pckt: *mut u8) -> bool {
        let mut buffer = [0_u8; 8];
        let udp = bpf_dynptr_slice(skb_ptr, off, buffer.as_mut_ptr(), 8);
        if udp.is_null() {
            return false;
        }
        if load8(pckt, 37) & 1 == 0 {
            store16(pckt, 32, load16(udp, 0));
            store16(pckt, 34, load16(udp, 2));
        } else {
            store16(pckt, 32, load16(udp, 2));
            store16(pckt, 34, load16(udp, 0));
        }
        true
    }

    #[inline(never)]
    fn parse_tcp(skb_ptr: *const u8, off: u64, pckt: *mut u8) -> bool {
        let mut buffer = [0_u8; 20];
        let tcp = bpf_dynptr_slice(skb_ptr, off, buffer.as_mut_ptr(), 20);
        if tcp.is_null() {
            return false;
        }
        if (load8(tcp, 13) >> 1) & 1 != 0 {
            store8(pckt, 37, load8(pckt, 37) | 2);
        }
        if load8(pckt, 37) & 1 == 0 {
            store16(pckt, 32, load16(tcp, 0));
            store16(pckt, 34, load16(tcp, 2));
        } else {
            store16(pckt, 32, load16(tcp, 2));
            store16(pckt, 34, load16(tcp, 0));
        }
        true
    }

    #[inline(never)]
    fn process_packet(
        skb_ptr: *const u8,
        eth: *mut u8,
        mut off: u64,
        is_ipv6: bool,
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let mut pckt_buf = [0_u8; 40];
        let pckt = pckt_buf.as_mut_ptr();
        let mut tkey_buf = [0_u8; 44];
        let tkey = tkey_buf.as_mut_ptr();
        let mut dst: *const u8 = ptr::null();
        let v4_intf_pos: u32 = 1;
        let v6_intf_pos: u32 = 2;
        let mut vip_buf = [0_u8; 24];
        let vip = vip_buf.as_mut_ptr();
        let mut tun_flag: i32 = 0;
        let pkt_bytes: u16;
        let ifindex: u32;
        store8(tkey, 21, 64);
        if is_ipv6 {
            let mut buffer = [0_u8; 40];
            let ip6h = bpf_dynptr_slice(skb_ptr, off, buffer.as_mut_ptr(), 40);
            if ip6h.is_null() {
                return 2;
            }
            let iph_len: u64 = 40;
            let protocol = load8(ip6h, 6);
            store8(pckt, 36, protocol);
            pkt_bytes = low16(load16(ip6h, 4)).swap_bytes();
            off += iph_len;
            if protocol == 44 {
                return 2;
            } else if protocol == 58 {
                let action = parse_icmpv6(skb_ptr, off, pckt);
                if action >= 0 {
                    return action;
                }
                off += 48;
            } else {
                for i in 0..4_isize {
                    store32(pckt, 4 * i, load32(ip6h, 8 + 4 * i));
                    store32(pckt, 16 + 4 * i, load32(ip6h, 24 + 4 * i));
                }
            }
        } else {
            let mut buffer = [0_u8; 20];
            let iph = bpf_dynptr_slice(skb_ptr, off, buffer.as_mut_ptr(), 20);
            if iph.is_null() || load8(iph, 0) & 0xf != 5 {
                return 2;
            }
            let protocol = load8(iph, 9);
            store8(pckt, 36, protocol);
            pkt_bytes = low16(load16(iph, 2)).swap_bytes();
            off += 20;
            if load16(iph, 6) & 65343 != 0 {
                return 2;
            }
            if protocol == 1 {
                let action = parse_icmp(skb_ptr, off, pckt);
                if action >= 0 {
                    return action;
                }
                off += 28;
            } else {
                store32(pckt, 0, load32(iph, 12));
                store32(pckt, 16, load32(iph, 16));
            }
        }
        let protocol = load8(pckt, 36);
        if protocol == 6 {
            if !parse_tcp(skb_ptr, off, pckt) {
                return 2;
            }
        } else if protocol == 17 {
            if !parse_udp(skb_ptr, off, pckt) {
                return 2;
            }
        } else {
            return 2;
        }
        if is_ipv6 {
            for i in 0..4_isize {
                store32(vip, 4 * i, load32(pckt, 16 + 4 * i));
            }
        } else {
            store32(vip, 0, load32(pckt, 16));
        }
        store16(vip, 16, load16(pckt, 34));
        store8(vip, 20, load8(pckt, 36));
        let mut vip_info = bpf_map_lookup_elem(&raw const VIP_MAP, vip);
        if vip_info.is_null() {
            store16(vip, 16, 0);
            vip_info = bpf_map_lookup_elem(&raw const VIP_MAP, vip);
            if vip_info.is_null() {
                return 2;
            }
            store16(pckt, 34, 0);
        }
        if load32(vip_info, 0) & 1 != 0 {
            store16(pckt, 32, 0);
        }
        if !get_packet_dst(&mut dst, pckt, vip_info, is_ipv6) {
            return 2;
        }
        if load8(dst, 16) & 1 != 0 {
            let cval = bpf_map_lookup_elem(
                &raw const CTL_ARRAY,
                ptr::from_ref(&v6_intf_pos).cast(),
            );
            if cval.is_null() {
                return 2;
            }
            ifindex = low32(load32(cval, 0));
            for i in 0..4_isize {
                store32(tkey, 4 + 4 * i, load32(dst, 4 * i));
            }
            tun_flag = 1;
        } else {
            let cval = bpf_map_lookup_elem(
                &raw const CTL_ARRAY,
                ptr::from_ref(&v4_intf_pos).cast(),
            );
            if cval.is_null() {
                return 2;
            }
            ifindex = low32(load32(cval, 0));
            store32(tkey, 4, load32(dst, 0));
        }
        let vip_num = low32(load32(vip_info, 4));
        let data_stats = bpf_map_lookup_elem(
            &raw const STATS,
            ptr::from_ref(&vip_num).cast(),
        );
        if data_stats.is_null() {
            return 2;
        }
        store64(data_stats, 8, load64(data_stats, 8).wrapping_add(1));
        store64(
            data_stats,
            0,
            load64(data_stats, 0).wrapping_add(u64::from(pkt_bytes)),
        );
        bpf_skb_set_tunnel_key(
            skb,
            tkey,
            44,
            i64::from(tun_flag).cast_unsigned(),
        );
        store32(eth, 0, load32(tkey, 4));
        low32(bpf_redirect(u64::from(ifindex), 0)).cast_signed()
    }

    #[inline(never)]
    fn balancer_ingress(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut buffer = [0_u8; 14];
        let b = buffer.as_mut_ptr();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let nh_off: u32 = 14;
        bpf_dynptr_from_skb(ctx, 0, ptr.as_mut_ptr().cast());
        let eth = bpf_dynptr_slice_rdwr(ptr.as_ptr().cast(), 0, b, 14);
        if eth.is_null() {
            return 2;
        }
        let eth_proto = low32(load16(eth, 12));
        let err = if eth_proto == u32::from(0x0800_u16.to_be()) {
            process_packet(
                ptr.as_ptr().cast(),
                eth,
                u64::from(nh_off),
                false,
                ctx.cast(),
            )
        } else if eth_proto == u32::from(0x86DD_u16.to_be()) {
            process_packet(
                ptr.as_ptr().cast(),
                eth,
                u64::from(nh_off),
                true,
                ctx.cast(),
            )
        } else {
            return 2;
        };
        if eth == b {
            bpf_dynptr_write(ptr.as_ptr().cast(), 0, b, 14, 0);
        }
        i64::from(err).cast_unsigned()
    }

    pending!(balancer_ingress => [LinuxSafe, XDP]);
};

/// `progs/test_xdp_meta.c:59` to `:669`, the twenty-two programs `ing_cls`,
/// `ing_cls_dynptr_read`, `ing_cls_dynptr_write`, `ing_cls_dynptr_slice`,
/// `ing_cls_dynptr_slice_rdwr`, `ing_cls_dynptr_offset_rd`,
/// `ing_cls_dynptr_offset_wr`, `ing_cls_dynptr_offset_oob`,
/// `ing_xdp_zalloc_meta`, `ing_xdp`, `clone_data_meta_survives_data_write`,
/// `clone_data_meta_survives_meta_write`,
/// `clone_meta_dynptr_survives_data_slice_write`,
/// `clone_meta_dynptr_survives_meta_slice_write`,
/// `clone_meta_dynptr_rw_before_data_dynptr_write`,
/// `clone_meta_dynptr_rw_before_meta_dynptr_write`, `dummy_lwt_xmit`,
/// `tc_is_meta_empty`, `helper_skb_vlan_push_pop`, `helper_skb_adjust_room`,
/// `helper_skb_change_head_tail` and `helper_skb_change_proto`, over the
/// `.bss` global `bool test_pass` and the `.rodata` array `meta_want`
/// (`META_SIZE` 32 bytes, `0x01` to `0x38`). The `static` function
/// `check_metadata` compares the 32 bytes of `meta_have` with `meta_want`
/// (`__builtin_memcmp`) and otherwise prints them through
/// `bpf_stream_printk(BPF_STDERR, ...)` (`bpf_stream_vprintk` with the six
/// 8-byte arguments `file`, `line`, `&meta_have[0x00]`, `&meta_have[0x10]`,
/// `&meta_want[0x00]` and `&meta_want[0x10]`), answering false;
/// `check_skb_metadata` answers whether the 32 bytes at `skb->data_meta`
/// (140) end within `skb->data` (76) and match; `is_test_packet_xdp` and
/// `is_test_packet_tc` load the last 32 bytes of the packet through
/// `bpf_xdp_load_bytes` past `bpf_xdp_get_buff_len` or `bpf_skb_load_bytes`
/// at `ctx->len - META_SIZE` (false for a packet shorter than 32 bytes or a
/// failed load) and compare them with `meta_want`. The metadata programs
/// read and write the metadata through the packet pointers `data_meta` and
/// `data`, through the skb meta dynptr (`bpf_dynptr_from_skb_meta`,
/// `bpf_dynptr_read`, `bpf_dynptr_write`, `bpf_dynptr_adjust(&meta,
/// chunk_len, bpf_dynptr_size(&meta))`, the slices of `NULL` buffers) in
/// chunks of `META_SIZE / 4`, and through the skb dynptr at
/// `sizeof(struct ethhdr)`; `ing_cls_dynptr_offset_oob` checks the answers
/// `-E2BIG` (-7) and `-ERANGE` (-34) and the null slices at `META_SIZE`;
/// the helper programs check the metadata again after `bpf_skb_vlan_push`
/// (`0`, 42 and 207), `bpf_skb_vlan_pop`, `bpf_skb_adjust_room` (1, -1 and
/// 256 with `BPF_ADJ_ROOM_MAC` 1), `bpf_skb_change_head` (1 and 256),
/// `bpf_skb_change_tail(ctx, ctx->len + 4096, 0)` and
/// `bpf_skb_change_proto` (`ETH_P_IPV6`, `ETH_P_IP`), each of which ends the
/// packet pointers. The `tc` programs return `TC_ACT_SHOT` (2),
/// `TC_ACT_UNSPEC` (-1) or `TC_ACT_OK` (0) as the source spells them, the
/// `xdp` programs `XDP_DROP` (1) or `XDP_PASS` (2), and `dummy_lwt_xmit`
/// `BPF_DROP` (2) where `bpf_skb_change_head(ctx, sizeof(struct ipv6hdr), 0)`
/// fails and `BPF_OK` (0) otherwise. `prog_tests/xdp_context_test_run.c`
/// states `ASSERT_OK_PTR(skel, "open and load skeleton")` on
/// `test_xdp_meta__open_and_load()`: the kernel loads every program.
const _: () = {
    const META_WANT: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x11, 0x12, 0x13, 0x14,
        0x15, 0x16, 0x17, 0x18, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
    ];
    const FILE: &[u8] = b"progs/test_xdp_meta.c\0";
    const FMT: &[u8] = b"FAIL:%s:%d: metadata mismatch\n  have:\n    %pI6\n    %pI6\n  want:\n    %pI6\n    %pI6\n\0";

    #[inline(always)]
    fn memcmp_want(meta_have: *const u8) -> bool {
        for i in 0..32_isize {
            if load8(meta_have, i) != u64::from(META_WANT[i.cast_unsigned()]) {
                return true;
            }
        }
        false
    }

    #[inline(never)]
    fn check_metadata(
        file: *const u8,
        line: i32,
        meta_have: *const u8,
    ) -> bool {
        if !memcmp_want(meta_have) {
            return true;
        }
        let param: [u64; 6] = [
            address(file),
            i64::from(line).cast_unsigned(),
            address(meta_have),
            address(meta_have.wrapping_add(0x10)),
            address(META_WANT.as_ptr()),
            address(META_WANT.as_ptr().wrapping_add(0x10)),
        ];
        bpf_stream_vprintk(2, FMT.as_ptr(), param.as_ptr().cast(), 48);
        false
    }

    #[inline(never)]
    fn check_skb_metadata(
        file: *const u8,
        line: i32,
        buffer: &[u8],
        meta: usize,
    ) -> bool {
        let meta = meta.min(buffer.len());
        let data_meta = buffer.as_ptr();
        let data = data_meta.wrapping_add(meta);
        data_meta.wrapping_add(32) <= data
            && check_metadata(file, line, data_meta)
    }

    #[inline(never)]
    fn is_test_packet_xdp(
        ctx: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> bool {
        let ctx = ctx.cast::<u8>();
        let mut meta_have = [0_u8; 32];
        let len = low32(bpf_xdp_get_buff_len(ctx));
        if len < 32 {
            return false;
        }
        if bpf_xdp_load_bytes(
            ctx,
            u64::from(len - 32),
            meta_have.as_mut_ptr(),
            32,
        )
        .cast_signed()
            != 0
        {
            return false;
        }
        if memcmp_want(meta_have.as_ptr()) {
            return false;
        }
        true
    }

    #[inline(never)]
    fn is_test_packet_tc(ctx: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> bool {
        let ctx = ctx.cast::<u8>();
        let mut meta_have = [0_u8; 32];
        if load32(ctx, 0) < 32 {
            return false;
        }
        if bpf_skb_load_bytes(
            ctx,
            u64::from(low32(load32(ctx, 0)).wrapping_sub(32)),
            meta_have.as_mut_ptr(),
            32,
        )
        .cast_signed()
            != 0
        {
            return false;
        }
        if memcmp_want(meta_have.as_ptr()) {
            return false;
        }
        true
    }

    #[inline(never)]
    fn ing_cls(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        buffer: &[u8],
        meta: usize,
        test_pass: &mut bool,
    ) -> u64 {
        let meta = meta.min(buffer.len());
        let meta_have = buffer.as_ptr();
        let data = meta_have.wrapping_add(meta);
        'out: {
            if meta_have.wrapping_add(32) > data {
                break 'out;
            }
            if !check_metadata(FILE.as_ptr(), 67, meta_have) {
                break 'out;
            }
            *test_pass = true;
        }
        2
    }

    #[inline(never)]
    fn ing_cls_dynptr_read(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut meta_have = [0_u8; 32];
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb_meta(ctx, 0, meta.as_mut_ptr().cast());
        bpf_dynptr_read(meta_have.as_mut_ptr(), 32, meta.as_ptr().cast(), 0, 0);
        'out: {
            if !check_metadata(FILE.as_ptr(), 85, meta_have.as_ptr()) {
                break 'out;
            }
            *test_pass = true;
        }
        2
    }

    #[inline(never)]
    fn ing_cls_dynptr_write(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut data = MaybeUninit::<[u8; 16]>::uninit();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(ctx, 0, data.as_mut_ptr().cast());
        let src =
            bpf_dynptr_slice(data.as_ptr().cast(), 14, ptr::null_mut(), 32);
        if src.is_null() {
            return 2;
        }
        bpf_dynptr_from_skb_meta(ctx, 0, meta.as_mut_ptr().cast());
        bpf_dynptr_write(meta.as_ptr().cast(), 0, src, 32, 0);
        (-1_i64).cast_unsigned()
    }

    #[inline(never)]
    fn ing_cls_dynptr_slice(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb_meta(ctx, 0, meta.as_mut_ptr().cast());
        let meta_have =
            bpf_dynptr_slice(meta.as_ptr().cast(), 0, ptr::null_mut(), 32);
        'out: {
            if meta_have.is_null() {
                break 'out;
            }
            if !check_metadata(FILE.as_ptr(), 123, meta_have) {
                break 'out;
            }
            *test_pass = true;
        }
        2
    }

    #[inline(never)]
    fn ing_cls_dynptr_slice_rdwr(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut data = MaybeUninit::<[u8; 16]>::uninit();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(ctx, 0, data.as_mut_ptr().cast());
        let src =
            bpf_dynptr_slice(data.as_ptr().cast(), 14, ptr::null_mut(), 32);
        if src.is_null() {
            return 2;
        }
        bpf_dynptr_from_skb_meta(ctx, 0, meta.as_mut_ptr().cast());
        let dst =
            bpf_dynptr_slice_rdwr(meta.as_ptr().cast(), 0, ptr::null_mut(), 32);
        if dst.is_null() {
            return 2;
        }
        for i in 0..32_isize {
            store8(dst, i, load8(src, i));
        }
        (-1_i64).cast_unsigned()
    }

    #[inline(never)]
    fn ing_cls_dynptr_offset_rd(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let chunk_len: u32 = 32 / 4;
        let mut meta_have = [0_u8; 32];
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        let mut dst = meta_have.as_mut_ptr();
        bpf_dynptr_from_skb_meta(ctx, 0, meta.as_mut_ptr().cast());
        bpf_dynptr_read(dst, u64::from(chunk_len), meta.as_ptr().cast(), 0, 0);
        dst = dst.wrapping_add(8);
        bpf_dynptr_adjust(
            meta.as_mut_ptr().cast(),
            u64::from(chunk_len),
            bpf_dynptr_size(meta.as_ptr().cast()),
        );
        bpf_dynptr_read(dst, u64::from(chunk_len), meta.as_ptr().cast(), 0, 0);
        dst = dst.wrapping_add(8);
        bpf_dynptr_read(
            dst,
            u64::from(chunk_len),
            meta.as_ptr().cast(),
            u64::from(chunk_len),
            0,
        );
        dst = dst.wrapping_add(8);
        'out: {
            let src = bpf_dynptr_slice(
                meta.as_ptr().cast(),
                u64::from(2 * chunk_len),
                ptr::null_mut(),
                u64::from(chunk_len),
            );
            if src.is_null() {
                break 'out;
            }
            for i in 0..8_isize {
                store8(dst, i, load8(src, i));
            }
            if !check_metadata(FILE.as_ptr(), 184, meta_have.as_ptr()) {
                break 'out;
            }
            *test_pass = true;
        }
        2
    }

    #[inline(never)]
    fn ing_cls_dynptr_offset_wr(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let chunk_len: u32 = 32 / 4;
        let mut payload = [0_u8; 32];
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        bpf_skb_load_bytes(ctx, 14, payload.as_mut_ptr(), 32);
        let mut src = payload.as_ptr();
        bpf_dynptr_from_skb_meta(ctx, 0, meta.as_mut_ptr().cast());
        bpf_dynptr_write(meta.as_ptr().cast(), 0, src, u64::from(chunk_len), 0);
        src = src.wrapping_add(8);
        bpf_dynptr_adjust(
            meta.as_mut_ptr().cast(),
            u64::from(chunk_len),
            bpf_dynptr_size(meta.as_ptr().cast()),
        );
        bpf_dynptr_write(meta.as_ptr().cast(), 0, src, u64::from(chunk_len), 0);
        src = src.wrapping_add(8);
        bpf_dynptr_write(
            meta.as_ptr().cast(),
            u64::from(chunk_len),
            src,
            u64::from(chunk_len),
            0,
        );
        src = src.wrapping_add(8);
        let dst = bpf_dynptr_slice_rdwr(
            meta.as_ptr().cast(),
            u64::from(2 * chunk_len),
            ptr::null_mut(),
            u64::from(chunk_len),
        );
        if dst.is_null() {
            return 2;
        }
        for i in 0..8_isize {
            store8(dst, i, load8(src, i));
        }
        (-1_i64).cast_unsigned()
    }

    #[inline(never)]
    fn ing_cls_dynptr_offset_oob(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        let mut md: u8 = 0;
        'fail: {
            let err = low32(bpf_dynptr_from_skb_meta(
                ctx,
                0,
                meta.as_mut_ptr().cast(),
            ))
            .cast_signed();
            if err != 0 {
                break 'fail;
            }
            let err = low32(
                bpf_dynptr_read(&raw mut md, 1, meta.as_ptr().cast(), 32, 0)
                    .cast_signed()
                    .cast_unsigned(),
            )
            .cast_signed();
            if err != -7 {
                break 'fail;
            }
            let err = low32(
                bpf_dynptr_write(meta.as_ptr().cast(), 32, &raw const md, 1, 0)
                    .cast_signed()
                    .cast_unsigned(),
            )
            .cast_signed();
            if err != -7 {
                break 'fail;
            }
            let err =
                low32(bpf_dynptr_adjust(meta.as_mut_ptr().cast(), 0, 32 + 1))
                    .cast_signed();
            if err != -34 {
                break 'fail;
            }
            let err = low32(bpf_dynptr_adjust(
                meta.as_mut_ptr().cast(),
                32 + 1,
                32 + 1,
            ))
            .cast_signed();
            if err != -34 {
                break 'fail;
            }
            let p =
                bpf_dynptr_slice(meta.as_ptr().cast(), 32, ptr::null_mut(), 1);
            if !p.is_null() {
                break 'fail;
            }
            let p = bpf_dynptr_slice_rdwr(
                meta.as_ptr().cast(),
                32,
                ptr::null_mut(),
                1,
            );
            if !p.is_null() {
                break 'fail;
            }
            return (-1_i64).cast_unsigned();
        }
        2
    }

    #[inline(never)]
    fn ing_xdp_zalloc_meta(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &mut [u8],
        meta: usize,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        if !is_test_packet_xdp(ctx.cast()) {
            return 1;
        }
        let ret = low32(bpf_xdp_adjust_meta(ctx, (-32_i64).cast_unsigned()))
            .cast_signed();
        if ret < 0 {
            return 1;
        }
        let off = meta.min(buffer.len());
        let range = buffer.as_mut_ptr_range();
        let meta = range.start;
        if meta.wrapping_add(32) > meta.wrapping_add(off) {
            return 1;
        }
        for i in 0..32_isize {
            store8(meta, i, 0);
        }
        2
    }

    #[inline(never)]
    fn ing_xdp(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        buffer: &mut [u8],
        meta: usize,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        if !is_test_packet_xdp(ctx.cast()) {
            return 1;
        }
        let ret = low32(bpf_xdp_adjust_meta(ctx, (-32_i64).cast_unsigned()))
            .cast_signed();
        if ret < 0 {
            return 1;
        }
        let off = meta.min(buffer.len());
        let range = buffer.as_mut_ptr_range();
        let data_meta = range.start;
        let data = data_meta.wrapping_add(off);
        if data_meta.wrapping_add(32) > data {
            return 1;
        }
        for i in 0..32_isize {
            store8(data_meta, i, u64::from(META_WANT[i.cast_unsigned()]));
        }
        2
    }

    #[inline(never)]
    fn clone_data_meta_survives_data_write(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        buffer: &mut [u8],
        meta: usize,
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let off = meta.min(buffer.len());
        let range = buffer.as_mut_ptr_range();
        let meta_have = range.start;
        let eth = meta_have.wrapping_add(off);
        'out: {
            if eth.wrapping_add(14) > range.end {
                break 'out;
            }
            if !is_test_packet_tc(ctx.cast()) {
                break 'out;
            }
            if meta_have.wrapping_add(32) > eth {
                break 'out;
            }
            if !check_metadata(FILE.as_ptr(), 373, meta_have) {
                break 'out;
            }
            store16(eth, 12, 42);
            *test_pass = true;
        }
        2
    }

    #[inline(never)]
    fn clone_data_meta_survives_meta_write(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        buffer: &mut [u8],
        meta: usize,
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let off = meta.min(buffer.len());
        let range = buffer.as_mut_ptr_range();
        let meta_have = range.start;
        let eth = meta_have.wrapping_add(off);
        'out: {
            if eth.wrapping_add(14) > range.end {
                break 'out;
            }
            if !is_test_packet_tc(ctx.cast()) {
                break 'out;
            }
            if meta_have.wrapping_add(32) > eth {
                break 'out;
            }
            if !check_metadata(FILE.as_ptr(), 403, meta_have) {
                break 'out;
            }
            store8(meta_have, 0, 42);
            *test_pass = true;
        }
        2
    }

    #[inline(never)]
    fn clone_meta_dynptr_survives_data_slice_write(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut data = MaybeUninit::<[u8; 16]>::uninit();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        let mut meta_have = [0_u8; 32];
        bpf_dynptr_from_skb(ctx, 0, data.as_mut_ptr().cast());
        let eth =
            bpf_dynptr_slice_rdwr(data.as_ptr().cast(), 0, ptr::null_mut(), 14);
        'out: {
            if eth.is_null() {
                break 'out;
            }
            if !is_test_packet_tc(ctx.cast()) {
                break 'out;
            }
            bpf_dynptr_from_skb_meta(ctx, 0, meta.as_mut_ptr().cast());
            bpf_dynptr_read(
                meta_have.as_mut_ptr(),
                32,
                meta.as_ptr().cast(),
                0,
                0,
            );
            if !check_metadata(FILE.as_ptr(), 435, meta_have.as_ptr()) {
                break 'out;
            }
            *test_pass = true;
        }
        2
    }

    #[inline(never)]
    fn clone_meta_dynptr_survives_meta_slice_write(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        'out: {
            if !is_test_packet_tc(ctx.cast()) {
                break 'out;
            }
            bpf_dynptr_from_skb_meta(ctx, 0, meta.as_mut_ptr().cast());
            let meta_have = bpf_dynptr_slice_rdwr(
                meta.as_ptr().cast(),
                0,
                ptr::null_mut(),
                32,
            );
            if meta_have.is_null() {
                break 'out;
            }
            if !check_metadata(FILE.as_ptr(), 462, meta_have) {
                break 'out;
            }
            *test_pass = true;
        }
        2
    }

    #[inline(never)]
    fn clone_meta_dynptr_rw_before_data_dynptr_write(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut data = MaybeUninit::<[u8; 16]>::uninit();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        let mut meta_have = [0_u8; 32];
        'out: {
            if !is_test_packet_tc(ctx.cast()) {
                break 'out;
            }
            bpf_dynptr_from_skb_meta(ctx, 0, meta.as_mut_ptr().cast());
            if bpf_dynptr_is_rdonly(meta.as_ptr().cast()) != 0 {
                break 'out;
            }
            let err = bpf_dynptr_read(
                meta_have.as_mut_ptr(),
                32,
                meta.as_ptr().cast(),
                0,
                0,
            )
            .cast_signed();
            if err != 0
                || !check_metadata(FILE.as_ptr(), 492, meta_have.as_ptr())
            {
                break 'out;
            }
            bpf_dynptr_from_skb(ctx, 0, data.as_mut_ptr().cast());
            bpf_dynptr_write(data.as_ptr().cast(), 12, b"x\0".as_ptr(), 1, 0);
            let err = bpf_dynptr_read(
                meta_have.as_mut_ptr(),
                32,
                meta.as_ptr().cast(),
                0,
                0,
            )
            .cast_signed();
            if err != 0
                || !check_metadata(FILE.as_ptr(), 500, meta_have.as_ptr())
            {
                break 'out;
            }
            *test_pass = true;
        }
        2
    }

    #[inline(never)]
    fn clone_meta_dynptr_rw_before_meta_dynptr_write(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut meta = MaybeUninit::<[u8; 16]>::uninit();
        let mut meta_have = [0_u8; 32];
        'out: {
            if !is_test_packet_tc(ctx.cast()) {
                break 'out;
            }
            bpf_dynptr_from_skb_meta(ctx, 0, meta.as_mut_ptr().cast());
            if bpf_dynptr_is_rdonly(meta.as_ptr().cast()) != 0 {
                break 'out;
            }
            let err = bpf_dynptr_read(
                meta_have.as_mut_ptr(),
                32,
                meta.as_ptr().cast(),
                0,
                0,
            )
            .cast_signed();
            if err != 0
                || !check_metadata(FILE.as_ptr(), 530, meta_have.as_ptr())
            {
                break 'out;
            }
            bpf_dynptr_write(meta.as_ptr().cast(), 0, meta_have.as_ptr(), 1, 0);
            let err = bpf_dynptr_read(
                meta_have.as_mut_ptr(),
                32,
                meta.as_ptr().cast(),
                0,
                0,
            )
            .cast_signed();
            if err != 0
                || !check_metadata(FILE.as_ptr(), 537, meta_have.as_ptr())
            {
                break 'out;
            }
            *test_pass = true;
        }
        2
    }

    #[inline(never)]
    fn dummy_lwt_xmit(context: &SkBuff<BPF_PROG_TYPE_LWT_XMIT>) -> u64 {
        if bpf_skb_change_head(ptr::from_ref(context).cast::<u8>(), 40, 0)
            .cast_signed()
            != 0
        {
            return 2;
        }
        0
    }

    #[inline(never)]
    fn tc_is_meta_empty(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        buffer: &[u8],
        meta: usize,
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        if !is_test_packet_tc(ctx.cast()) {
            return 0;
        }
        let data_meta = buffer.as_ptr();
        let data = data_meta.wrapping_add(meta.min(buffer.len()));
        if data_meta != data {
            return 0;
        }
        *test_pass = true;
        0
    }

    #[inline(never)]
    fn helper_skb_vlan_push_pop(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        pulled: [(&[u8], usize); 2],
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        'out: {
            if bpf_skb_vlan_push(ctx, 0, 42).cast_signed() != 0 {
                break 'out;
            }
            if bpf_skb_vlan_push(ctx, 0, 207).cast_signed() != 0 {
                break 'out;
            }
            if !check_skb_metadata(FILE.as_ptr(), 582, pulled[0].0, pulled[0].1)
            {
                break 'out;
            }
            if bpf_skb_vlan_pop(ctx).cast_signed() != 0 {
                break 'out;
            }
            if bpf_skb_vlan_pop(ctx).cast_signed() != 0 {
                break 'out;
            }
            if !check_skb_metadata(FILE.as_ptr(), 592, pulled[1].0, pulled[1].1)
            {
                break 'out;
            }
            *test_pass = true;
        }
        2
    }

    #[inline(never)]
    fn helper_skb_adjust_room(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        pulled: [(&[u8], usize); 3],
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        'out: {
            if bpf_skb_adjust_room(ctx, 1, 1, 0).cast_signed() != 0 {
                break 'out;
            }
            if !check_skb_metadata(FILE.as_ptr(), 610, pulled[0].0, pulled[0].1)
            {
                break 'out;
            }
            if bpf_skb_adjust_room(ctx, (-1_i64).cast_unsigned(), 1, 0)
                .cast_signed()
                != 0
            {
                break 'out;
            }
            if !check_skb_metadata(FILE.as_ptr(), 618, pulled[1].0, pulled[1].1)
            {
                break 'out;
            }
            if bpf_skb_adjust_room(ctx, 256, 1, 0).cast_signed() != 0 {
                break 'out;
            }
            if !check_skb_metadata(FILE.as_ptr(), 626, pulled[2].0, pulled[2].1)
            {
                break 'out;
            }
            *test_pass = true;
        }
        2
    }

    #[inline(never)]
    fn helper_skb_change_head_tail(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        pulled: [(&[u8], usize); 3],
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        'out: {
            if bpf_skb_change_head(ctx, 1, 0).cast_signed() != 0 {
                break 'out;
            }
            if !check_skb_metadata(FILE.as_ptr(), 644, pulled[0].0, pulled[0].1)
            {
                break 'out;
            }
            if bpf_skb_change_head(ctx, 256, 0).cast_signed() != 0 {
                break 'out;
            }
            if !check_skb_metadata(FILE.as_ptr(), 652, pulled[1].0, pulled[1].1)
            {
                break 'out;
            }
            if bpf_skb_change_tail(
                ctx,
                u64::from(low32(load32(ctx, 0)).wrapping_add(4096)),
                0,
            )
            .cast_signed()
                != 0
            {
                break 'out;
            }
            if !check_skb_metadata(FILE.as_ptr(), 660, pulled[2].0, pulled[2].1)
            {
                break 'out;
            }
            *test_pass = true;
        }
        2
    }

    #[inline(never)]
    fn helper_skb_change_proto(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        pulled: [(&[u8], usize); 2],
        test_pass: &mut bool,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        'out: {
            if bpf_skb_change_proto(ctx, u64::from(0x86DD_u16.to_be()), 0)
                .cast_signed()
                != 0
            {
                break 'out;
            }
            if !check_skb_metadata(FILE.as_ptr(), 677, pulled[0].0, pulled[0].1)
            {
                break 'out;
            }
            if bpf_skb_change_proto(ctx, u64::from(0x0800_u16.to_be()), 0)
                .cast_signed()
                != 0
            {
                break 'out;
            }
            if !check_skb_metadata(FILE.as_ptr(), 684, pulled[1].0, pulled[1].1)
            {
                break 'out;
            }
            *test_pass = true;
        }
        2
    }

    pending!(
        ing_cls,
        ing_cls_dynptr_read,
        ing_cls_dynptr_write,
        ing_cls_dynptr_slice,
        ing_cls_dynptr_slice_rdwr,
        ing_cls_dynptr_offset_rd,
        ing_cls_dynptr_offset_wr,
        ing_cls_dynptr_offset_oob,
        ing_xdp_zalloc_meta,
        ing_xdp,
        clone_data_meta_survives_data_write,
        clone_data_meta_survives_meta_write,
        clone_meta_dynptr_survives_data_slice_write,
        clone_meta_dynptr_survives_meta_slice_write,
        clone_meta_dynptr_rw_before_data_dynptr_write,
        clone_meta_dynptr_rw_before_meta_dynptr_write,
        dummy_lwt_xmit,
        tc_is_meta_empty,
        helper_skb_vlan_push_pop,
        helper_skb_adjust_room,
        helper_skb_change_head_tail,
        helper_skb_change_proto,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_xdp_noinline.c:774` and `:793`, `balancer_ingress_v4` and
/// `balancer_ingress_v6`, over the hash map `vip_map` (512 of the 24-byte
/// `struct vip_definition`: `vip` 0, `port` 16, `family` 18, `proto` 20, to
/// `struct vip_meta`: `flags` 0, `vip_num` 4), the LRU hash `lru_cache` (300
/// of the 40-byte `struct flow_key` to `struct real_pos_lru`: `pos` 0,
/// `atime` 8), the arrays `ch_rings` (`12 * 655` `__u32`), `reals` (40 of
/// `struct real_definition`: `dst` 0, `flags` 16) and `ctl_array` (16 of
/// `struct ctl_value`, `mac` 0) and the per-CPU array `stats` (515 of
/// `struct lb_stats`: `v2` 0, `v1` 8): each `xdp` program returns
/// `XDP_DROP` (1) where the 14-byte `struct eth_hdr` passes `data_end` or
/// `bpf_ntohs(eth_proto)` differs from `ETH_P_IP` (`ETH_P_IPV6`), and
/// otherwise `process_packet` at 14. The `__noinline` local functions:
/// `jhash`, `__jhash_nwords` and `jhash_2words` (the kernel hash);
/// `calc_offset` (14 plus 40 or 20, plus 48 or 28 for ICMP); `parse_udp` and
/// `parse_tcp` (the ports of the 44-byte `struct packet_description`, `flow`
/// 0 with `port16` 32 and 34 and `proto` 36, `flags` 40, at `calc_offset`,
/// swapped for the ICMP flag 1, the flag 2 for `syn`); `encap_v6` and
/// `encap_v4` (`bpf_xdp_adjust_head` by -40 or -20, the new Ethernet header
/// from `cval->mac` and the old `eth_dest`, `eth_proto` 56710 or 8, the
/// outer IPv6 header with `nexthdr` 41, `hop_limit` 4, the source words 1,
/// 2, 3 and `srcv6[3] ^ port16[0]` and the real as destination, or the
/// outer IPv4 header with `tos` 1, `ttl` 4, `saddr` `((0xFFFF0000 &
/// ip_suffix) | 4268) ^ dst->dst` and the folded checksum of its ten 16-bit
/// words, followed by `bpf_xdp_adjust_head(xdp, (int)sizeof(struct
/// iphdr))`); `swap_mac_and_send` (`XDP_TX` 3); `send_icmp_reply` and
/// `send_icmp6_reply` (the echo reply of type 0 or 129 with the swapped
/// addresses, `XDP_DROP` where the headers pass `data_end`); `parse_icmpv6`
/// and `parse_icmp` (the echo reply for type 128 or 8, `XDP_PASS` (2) for a
/// type other than 3 or code other than 4, the inner header into the
/// description, -1); `get_packet_hash`; `get_packet_dst` (the hash of 16
/// bytes for IPv6 or the flag 4, the ports and source cleared for the flag
/// 8, false for a hash other than `0x358459b7` and `0x2f4bc6bb`, the real
/// through `ch_rings` at `2 * vip_num + hash % 2` and `reals`, and without
/// the flag 2 the connection rate in `stats` at `512 + 2` against
/// `bpf_ktime_get_ns()` and the LRU entry through `bpf_map_update_elem`);
/// `connection_table_lookup` (the LRU entry, its `atime` within 300000 for
/// UDP, the real at `pos`); `process_l3_headers_v6` and
/// `process_l3_headers_v4` (the header at `off` within the `data` and
/// `data_end` the array `extra_args` holds, `XDP_DROP` for the protocol 45
/// or an IPv4 `ihl` other than 5 or a fragment, the ICMP parse for 59 or
/// `IPPROTO_ICMP`); and `process_packet` (`XDP_TX` for a protocol other than
/// TCP and UDP, `XDP_PASS` where both VIP lookups fail, `XDP_DROP` past
/// 1400 bytes, the counters at 512, 513 and `vip_num`, the encapsulation of
/// the real, and the store of `dst->dst` over the first 4 bytes of the
/// packet the helpers leave, within `data_end`, returning `XDP_DROP`).
/// `prog_tests/xdp_noinline.c` states `ASSERT_OK_PTR(skel,
/// "skel_open_and_load")` on `test_xdp_noinline__open_and_load()`: the
/// kernel loads both programs.
const _: () = {
    static VIP_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 24, 8, 512, 0);
    static LRU_CACHE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_HASH, 40, 16, 300, BPF_F_NO_COMMON_LRU);
    static CH_RINGS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 7860, 0);
    static REALS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 20, 40, 0);
    static STATS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 16, 515, 0);
    static CTL_ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 16, 0);

    #[inline(always)]
    fn rol32(word: u32, shift: u32) -> u32 {
        (word << shift) | (word >> (shift.wrapping_neg() & 31))
    }

    #[inline(always)]
    fn jhash_mix(a: &mut u32, b: &mut u32, c: &mut u32) {
        *a = a.wrapping_sub(*c);
        *a ^= rol32(*c, 4);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= rol32(*a, 6);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= rol32(*b, 8);
        *b = b.wrapping_add(*a);
        *a = a.wrapping_sub(*c);
        *a ^= rol32(*c, 16);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= rol32(*a, 19);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= rol32(*b, 4);
        *b = b.wrapping_add(*a);
    }

    #[inline(always)]
    fn jhash_final(a: &mut u32, b: &mut u32, c: &mut u32) {
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 14));
        *a ^= *c;
        *a = a.wrapping_sub(rol32(*c, 11));
        *b ^= *a;
        *b = b.wrapping_sub(rol32(*a, 25));
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 16));
        *a ^= *c;
        *a = a.wrapping_sub(rol32(*c, 4));
        *b ^= *a;
        *b = b.wrapping_sub(rol32(*a, 14));
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 24));
    }

    #[inline(never)]
    fn jhash(key: *const u8, mut length: u32, initval: u32) -> u32 {
        let mut k = key;
        let mut a = 0xdeadbeef_u32.wrapping_add(length).wrapping_add(initval);
        let mut b = a;
        let mut c = a;
        while length > 12 {
            a = a.wrapping_add(low32(load32(k, 0)));
            b = b.wrapping_add(low32(load32(k, 4)));
            c = c.wrapping_add(low32(load32(k, 8)));
            jhash_mix(&mut a, &mut b, &mut c);
            length -= 12;
            k = k.wrapping_add(12);
        }
        let byte = |i: isize| low32(load8(k, i));
        if length >= 12 {
            c = c.wrapping_add(byte(11) << 24);
        }
        if length >= 11 {
            c = c.wrapping_add(byte(10) << 16);
        }
        if length >= 10 {
            c = c.wrapping_add(byte(9) << 8);
        }
        if length >= 9 {
            c = c.wrapping_add(byte(8));
        }
        if length >= 8 {
            b = b.wrapping_add(byte(7) << 24);
        }
        if length >= 7 {
            b = b.wrapping_add(byte(6) << 16);
        }
        if length >= 6 {
            b = b.wrapping_add(byte(5) << 8);
        }
        if length >= 5 {
            b = b.wrapping_add(byte(4));
        }
        if length >= 4 {
            a = a.wrapping_add(byte(3) << 24);
        }
        if length >= 3 {
            a = a.wrapping_add(byte(2) << 16);
        }
        if length >= 2 {
            a = a.wrapping_add(byte(1) << 8);
        }
        if length >= 1 {
            a = a.wrapping_add(byte(0));
            jhash_final(&mut a, &mut b, &mut c);
        }
        c
    }

    #[inline(never)]
    fn __jhash_nwords(mut a: u32, mut b: u32, mut c: u32, initval: u32) -> u32 {
        global();
        a = a.wrapping_add(initval);
        b = b.wrapping_add(initval);
        c = c.wrapping_add(initval);
        jhash_final(&mut a, &mut b, &mut c);
        c
    }

    #[inline(never)]
    fn jhash_2words(a: u32, b: u32, initval: u32) -> u32 {
        global();
        __jhash_nwords(
            a,
            b,
            0,
            initval.wrapping_add(0xdeadbeef).wrapping_add(2 << 2),
        )
    }

    #[inline(never)]
    fn calc_offset(is_ipv6: bool, is_icmp: bool) -> u64 {
        let mut off: u64 = 14;
        if is_ipv6 {
            off += 40;
            if is_icmp {
                off += 8 + 40;
            }
        } else {
            off += 20;
            if is_icmp {
                off += 8 + 20;
            }
        }
        off
    }

    #[inline(never)]
    fn parse_udp(
        data: *const u8,
        data_end: *const u8,
        is_ipv6: bool,
        pckt: *mut u8,
    ) -> bool {
        let is_icmp = load8(pckt, 40) & (1 << 0) != 0;
        let off = calc_offset(is_ipv6, is_icmp);
        let udp = data.wrapping_add(offset(off));
        if udp.wrapping_add(8) > data_end {
            return false;
        }
        if !is_icmp {
            store16(pckt, 32, load16(udp, 0));
            store16(pckt, 34, load16(udp, 2));
        } else {
            store16(pckt, 32, load16(udp, 2));
            store16(pckt, 34, load16(udp, 0));
        }
        true
    }

    #[inline(never)]
    fn parse_tcp(
        data: *const u8,
        data_end: *const u8,
        is_ipv6: bool,
        pckt: *mut u8,
    ) -> bool {
        let is_icmp = load8(pckt, 40) & (1 << 0) != 0;
        let off = calc_offset(is_ipv6, is_icmp);
        let tcp = data.wrapping_add(offset(off));
        if tcp.wrapping_add(20) > data_end {
            return false;
        }
        if (load8(tcp, 13) >> 1) & 1 != 0 {
            store8(pckt, 40, load8(pckt, 40) | (1 << 1));
        }
        if !is_icmp {
            store16(pckt, 32, load16(tcp, 0));
            store16(pckt, 34, load16(tcp, 2));
        } else {
            store16(pckt, 32, load16(tcp, 2));
            store16(pckt, 34, load16(tcp, 0));
        }
        true
    }

    #[inline(never)]
    fn encap_v6(
        xdp: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        cval: *const u8,
        pckt: *const u8,
        dst: *const u8,
        pkt_bytes: u32,
        pulled: &mut [u8],
    ) -> bool {
        let xdp = xdp.cast::<u8>();
        if bpf_xdp_adjust_head(xdp, i64::from(0 - 40).cast_unsigned())
            .cast_signed()
            != 0
        {
            return false;
        }
        let range = pulled.as_mut_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let new_eth = data;
        let ip6h = data.wrapping_add(14);
        let old_eth = data.wrapping_add(40);
        if new_eth.wrapping_add(14) > data_end
            || old_eth.wrapping_add(14) > data_end
            || ip6h.wrapping_add(40) > data_end
        {
            return false;
        }
        for i in 0..6_isize {
            store8(new_eth, i, load8(cval, i));
        }
        for i in 0..6_isize {
            store8(new_eth, 6 + i, load8(old_eth, i));
        }
        store16(new_eth, 12, 56710);
        store8(ip6h, 0, (load8(ip6h, 0) & 0x0f) | (6 << 4));
        store8(ip6h, 0, load8(ip6h, 0) & 0xf0);
        store8(ip6h, 1, 0);
        store8(ip6h, 2, 0);
        store8(ip6h, 3, 0);
        store8(ip6h, 6, 41);
        let ip_suffix = low32(load32(pckt, 12)) ^ low32(load16(pckt, 32));
        store16(ip6h, 4, u64::from(low16(u64::from(pkt_bytes) + 40).to_be()));
        store8(ip6h, 7, 4);
        store32(ip6h, 8, 1);
        store32(ip6h, 12, 2);
        store32(ip6h, 16, 3);
        store32(ip6h, 20, u64::from(ip_suffix));
        for i in 0..4_isize {
            store32(ip6h, 24 + 4 * i, load32(dst, 4 * i));
        }
        true
    }

    #[inline(never)]
    fn encap_v4(
        xdp: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        cval: *const u8,
        pckt: *const u8,
        dst: *const u8,
        pkt_bytes: u32,
        pulled: &mut [u8],
    ) -> bool {
        let xdp = xdp.cast::<u8>();
        let mut ip_suffix = u32::from(low16(load16(pckt, 32)).swap_bytes());
        let mut csum: u32 = 0;
        ip_suffix <<= 15;
        ip_suffix ^= low32(load32(pckt, 0));
        if bpf_xdp_adjust_head(xdp, i64::from(0 - 20).cast_unsigned())
            .cast_signed()
            != 0
        {
            return false;
        }
        let range = pulled.as_mut_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let new_eth = data;
        let iph = data.wrapping_add(14);
        let old_eth = data.wrapping_add(20);
        if new_eth.wrapping_add(14) > data_end
            || old_eth.wrapping_add(14) > data_end
            || iph.wrapping_add(20) > data_end
        {
            return false;
        }
        for i in 0..6_isize {
            store8(new_eth, i, load8(cval, i));
        }
        for i in 0..6_isize {
            store8(new_eth, 6 + i, load8(old_eth, i));
        }
        store16(new_eth, 12, 8);
        store8(iph, 0, (load8(iph, 0) & 0x0f) | (4 << 4));
        store8(iph, 0, (load8(iph, 0) & 0xf0) | 5);
        store16(iph, 6, 0);
        store8(iph, 9, 4);
        store16(iph, 10, 0);
        store8(iph, 1, 1);
        store16(iph, 2, u64::from(low16(u64::from(pkt_bytes) + 20).to_be()));
        store32(
            iph,
            12,
            u64::from(
                ((0xFFFF0000 & ip_suffix) | 4268) ^ low32(load32(dst, 0)),
            ),
        );
        store8(iph, 8, 4);
        for i in 0..10_isize {
            csum = csum.wrapping_add(low32(load16(iph, 2 * i)));
        }
        store16(
            iph,
            10,
            u64::from(!low16(u64::from((csum & 0xffff) + (csum >> 16)))),
        );
        if bpf_xdp_adjust_head(xdp, 20).cast_signed() != 0 {
            return false;
        }
        true
    }

    #[inline(never)]
    fn swap_mac_and_send(data: *mut u8, _data_end: *const u8) -> i32 {
        let mut tmp_mac = [0_u8; 6];
        let tmp = tmp_mac.as_mut_ptr();
        let eth = data;
        for i in 0..6_isize {
            store8(tmp, i, load8(eth, 6 + i));
        }
        for i in 0..6_isize {
            store8(eth, 6 + i, load8(eth, i));
        }
        for i in 0..6_isize {
            store8(eth, i, load8(tmp, i));
        }
        3
    }

    #[inline(never)]
    fn send_icmp_reply(data: *mut u8, data_end: *const u8) -> i32 {
        let mut csum: u32 = 0;
        let mut off: u64 = 0;
        if data.wrapping_add(14 + 20 + 8).cast_const() > data_end {
            return 1;
        }
        off += 14;
        let iph = data.wrapping_add(offset(off));
        off += 20;
        let icmp_hdr = data.wrapping_add(offset(off));
        store8(icmp_hdr, 0, 0);
        store16(
            icmp_hdr,
            2,
            u64::from(low16(load16(icmp_hdr, 2)).wrapping_add(0x0007)),
        );
        store8(iph, 8, 4);
        let tmp_addr = load32(iph, 16);
        store32(iph, 16, load32(iph, 12));
        store32(iph, 12, tmp_addr);
        store16(iph, 10, 0);
        for i in 0..10_isize {
            csum = csum.wrapping_add(low32(load16(iph, 2 * i)));
        }
        store16(
            iph,
            10,
            u64::from(!low16(u64::from((csum & 0xffff) + (csum >> 16)))),
        );
        swap_mac_and_send(data, data_end)
    }

    #[inline(never)]
    fn send_icmp6_reply(data: *mut u8, data_end: *const u8) -> i32 {
        let mut tmp_addr = [0_u8; 16];
        let tmp = tmp_addr.as_mut_ptr();
        let mut off: u64 = 0;
        if data.wrapping_add(14 + 40 + 8).cast_const() > data_end {
            return 1;
        }
        off += 14;
        let ip6h = data.wrapping_add(offset(off));
        off += 40;
        let icmp_hdr = data.wrapping_add(offset(off));
        store8(icmp_hdr, 0, 129);
        store16(
            icmp_hdr,
            2,
            u64::from(low16(load16(icmp_hdr, 2)).wrapping_sub(0x0001)),
        );
        store8(ip6h, 7, 4);
        for i in 0..4_isize {
            store32(tmp, 4 * i, load32(ip6h, 8 + 4 * i));
        }
        for i in 0..4_isize {
            store32(ip6h, 8 + 4 * i, load32(ip6h, 24 + 4 * i));
        }
        for i in 0..4_isize {
            store32(ip6h, 24 + 4 * i, load32(tmp, 4 * i));
        }
        swap_mac_and_send(data, data_end)
    }

    #[inline(never)]
    fn parse_icmpv6(
        data: *mut u8,
        data_end: *const u8,
        mut off: u64,
        pckt: *mut u8,
    ) -> i32 {
        let icmp_hdr = data.wrapping_add(offset(off));
        if icmp_hdr.wrapping_add(8).cast_const() > data_end {
            return 1;
        }
        if load8(icmp_hdr, 0) == 128 {
            return send_icmp6_reply(data, data_end);
        }
        if load8(icmp_hdr, 0) != 3 {
            return 2;
        }
        off += 8;
        let ip6h = data.wrapping_add(offset(off));
        if ip6h.wrapping_add(40).cast_const() > data_end {
            return 1;
        }
        store8(pckt, 36, load8(ip6h, 6));
        store8(pckt, 40, load8(pckt, 40) | (1 << 0));
        for i in 0..4_isize {
            store32(pckt, 4 * i, load32(ip6h, 24 + 4 * i));
            store32(pckt, 16 + 4 * i, load32(ip6h, 8 + 4 * i));
        }
        -1
    }

    #[inline(never)]
    fn parse_icmp(
        data: *mut u8,
        data_end: *const u8,
        mut off: u64,
        pckt: *mut u8,
    ) -> i32 {
        let icmp_hdr = data.wrapping_add(offset(off));
        if icmp_hdr.wrapping_add(8).cast_const() > data_end {
            return 1;
        }
        if load8(icmp_hdr, 0) == 8 {
            return send_icmp_reply(data, data_end);
        }
        if load8(icmp_hdr, 0) != 3 || load8(icmp_hdr, 1) != 4 {
            return 2;
        }
        off += 8;
        let iph = data.wrapping_add(offset(off));
        if iph.wrapping_add(20).cast_const() > data_end {
            return 1;
        }
        if load8(iph, 0) & 0xf != 5 {
            return 1;
        }
        store8(pckt, 36, load8(iph, 9));
        store8(pckt, 40, load8(pckt, 40) | (1 << 0));
        store32(pckt, 0, load32(iph, 16));
        store32(pckt, 16, load32(iph, 12));
        -1
    }

    #[inline(never)]
    fn get_packet_hash(pckt: *const u8, hash_16bytes: bool) -> u32 {
        if hash_16bytes {
            jhash_2words(jhash(pckt, 16, 12), low32(load32(pckt, 32)), 24)
        } else {
            jhash_2words(low32(load32(pckt, 0)), low32(load32(pckt, 32)), 24)
        }
    }

    #[inline(never)]
    fn get_packet_dst(
        real: &mut *const u8,
        pckt: *mut u8,
        vip_info: *const u8,
        is_ipv6: bool,
        lru_map: *const BpfMap,
    ) -> bool {
        let mut new_dst_lru = [0_u8; 16];
        let mut hash_16bytes = is_ipv6;
        if load32(vip_info, 0) & (1 << 2) != 0 {
            hash_16bytes = true;
        }
        if load32(vip_info, 0) & (1 << 3) != 0 {
            store16(pckt, 32, load16(pckt, 34));
            for i in 0..16_isize {
                store8(pckt, i, 0);
            }
        }
        let hash = get_packet_hash(pckt, hash_16bytes);
        if hash != 0x358459b7 && hash != 0x2f4bc6bb {
            return false;
        }
        let mut key = 2_u32
            .wrapping_mul(low32(load32(vip_info, 4)))
            .wrapping_add(hash % 2);
        let real_pos = bpf_map_lookup_elem(
            &raw const CH_RINGS,
            ptr::from_ref(&key).cast(),
        );
        if real_pos.is_null() {
            return false;
        }
        key = low32(load32(real_pos, 0));
        *real =
            bpf_map_lookup_elem(&raw const REALS, ptr::from_ref(&key).cast());
        if real.is_null() {
            return false;
        }
        if load32(vip_info, 0) & (1 << 1) == 0 {
            let conn_rate_key: u32 = 512 + 2;
            let conn_rate_stats = bpf_map_lookup_elem(
                &raw const STATS,
                ptr::from_ref(&conn_rate_key).cast(),
            );
            if conn_rate_stats.is_null() {
                return true;
            }
            let cur_time = bpf_ktime_get_ns();
            if (cur_time.wrapping_sub(load64(conn_rate_stats, 0)) >> 32)
                > 0xffFFFF
            {
                store64(conn_rate_stats, 8, 1);
                store64(conn_rate_stats, 0, cur_time);
            } else {
                store64(
                    conn_rate_stats,
                    8,
                    load64(conn_rate_stats, 8).wrapping_add(1),
                );
                if load64(conn_rate_stats, 8) >= 1 {
                    return true;
                }
            }
            let n = new_dst_lru.as_mut_ptr();
            if load8(pckt, 36) == 17 {
                store64(n, 8, cur_time);
            }
            store32(n, 0, u64::from(key));
            bpf_map_update_elem(lru_map.cast(), pckt, n, 0);
        }
        true
    }

    #[inline(never)]
    fn connection_table_lookup(
        real: &mut *const u8,
        pckt: *const u8,
        lru_map: *const BpfMap,
    ) {
        let dst_lru = bpf_map_lookup_elem(lru_map.cast(), pckt);
        if dst_lru.is_null() {
            return;
        }
        if load8(pckt, 36) == 17 {
            let cur_time = bpf_ktime_get_ns();
            if cur_time.wrapping_sub(load64(dst_lru, 8)) > 300000 {
                return;
            }
            store64(dst_lru, 8, cur_time);
        }
        let key = low32(load32(dst_lru, 0));
        *real =
            bpf_map_lookup_elem(&raw const REALS, ptr::from_ref(&key).cast());
    }

    #[inline(never)]
    fn process_l3_headers_v6(
        pckt: *mut u8,
        protocol: &mut u8,
        mut off: u64,
        pkt_bytes: &mut u16,
        extra_args: &[*mut u8; 2],
    ) -> i32 {
        let data = extra_args[0];
        let data_end = extra_args[1].cast_const();
        let ip6h = data.wrapping_add(offset(off));
        if ip6h.wrapping_add(40).cast_const() > data_end {
            return 1;
        }
        let iph_len: u64 = 40;
        *protocol = low8(load8(ip6h, 6));
        store8(pckt, 36, u64::from(*protocol));
        *pkt_bytes = low16(load16(ip6h, 4)).swap_bytes();
        off += iph_len;
        if *protocol == 45 {
            return 1;
        } else if *protocol == 59 {
            let action = parse_icmpv6(data, data_end, off, pckt);
            if action >= 0 {
                return action;
            }
        } else {
            for i in 0..4_isize {
                store32(pckt, 4 * i, load32(ip6h, 8 + 4 * i));
                store32(pckt, 16 + 4 * i, load32(ip6h, 24 + 4 * i));
            }
        }
        -1
    }

    #[inline(never)]
    fn process_l3_headers_v4(
        pckt: *mut u8,
        protocol: &mut u8,
        mut off: u64,
        pkt_bytes: &mut u16,
        extra_args: &[*mut u8; 2],
    ) -> i32 {
        let data = extra_args[0];
        let data_end = extra_args[1].cast_const();
        let iph = data.wrapping_add(offset(off));
        if iph.wrapping_add(20).cast_const() > data_end {
            return 1;
        }
        if load8(iph, 0) & 0xf != 5 {
            return 1;
        }
        *protocol = low8(load8(iph, 9));
        store8(pckt, 36, u64::from(*protocol));
        *pkt_bytes = low16(load16(iph, 2)).swap_bytes();
        off += 20;
        if load16(iph, 6) & 65343 != 0 {
            return 1;
        }
        if *protocol == 1 {
            let action = parse_icmp(data, data_end, off, pckt);
            if action >= 0 {
                return action;
            }
        } else {
            store32(pckt, 0, load32(iph, 12));
            store32(pckt, 16, load32(iph, 16));
        }
        -1
    }

    #[inline(never)]
    fn process_packet(
        data: *mut u8,
        off: u64,
        data_end: *mut u8,
        is_ipv6: bool,
        xdp: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        pulled: &mut [u8],
        pulled2: &mut [u8],
    ) -> i32 {
        let xdp = xdp.cast::<u8>();
        let mut dst: *const u8 = ptr::null();
        let mut pckt_buf = [0_u8; 44];
        let pckt = pckt_buf.as_mut_ptr();
        let mut vip_buf = [0_u8; 24];
        let vip = vip_buf.as_mut_ptr();
        let lru_map = &raw const LRU_CACHE;
        let lru_stats_key: u32 = 513;
        let mac_addr_pos: u32 = 0;
        let stats_key: u32 = 512;
        let mut pkt_bytes: u16 = 0;
        let mut protocol: u8 = 0;
        let extra_args: [*mut u8; 2] = [data, data_end];
        let action = if is_ipv6 {
            process_l3_headers_v6(
                pckt,
                &mut protocol,
                off,
                &mut pkt_bytes,
                &extra_args,
            )
        } else {
            process_l3_headers_v4(
                pckt,
                &mut protocol,
                off,
                &mut pkt_bytes,
                &extra_args,
            )
        };
        if action >= 0 {
            return action;
        }
        protocol = low8(load8(pckt, 36));
        if protocol == 6 {
            if !parse_tcp(data, data_end, is_ipv6, pckt) {
                return 1;
            }
        } else if protocol == 17 {
            if !parse_udp(data, data_end, is_ipv6, pckt) {
                return 1;
            }
        } else {
            return 3;
        }
        if is_ipv6 {
            for i in 0..4_isize {
                store32(vip, 4 * i, load32(pckt, 16 + 4 * i));
            }
        } else {
            store32(vip, 0, load32(pckt, 16));
        }
        store16(vip, 16, load16(pckt, 34));
        store8(vip, 20, load8(pckt, 36));
        let mut vip_info = bpf_map_lookup_elem(&raw const VIP_MAP, vip);
        if vip_info.is_null() {
            store16(vip, 16, 0);
            vip_info = bpf_map_lookup_elem(&raw const VIP_MAP, vip);
            if vip_info.is_null() {
                return 2;
            }
            if load32(vip_info, 0) & (1 << 4) == 0 {
                store16(pckt, 34, 0);
            }
        }
        if address(data_end).wrapping_sub(address(data)).cast_signed() > 1400 {
            return 1;
        }
        let data_stats = bpf_map_lookup_elem(
            &raw const STATS,
            ptr::from_ref(&stats_key).cast(),
        );
        if data_stats.is_null() {
            return 1;
        }
        store64(data_stats, 8, load64(data_stats, 8).wrapping_add(1));
        'out: {
            if dst.is_null() {
                if load32(vip_info, 0) & (1 << 0) != 0 {
                    store16(pckt, 32, 0);
                }
                if load8(pckt, 40) & (1 << 1) == 0
                    && load32(vip_info, 0) & (1 << 1) == 0
                {
                    connection_table_lookup(&mut dst, pckt, lru_map);
                }
                if !dst.is_null() {
                    break 'out;
                }
                if load8(pckt, 36) == 6 {
                    let lru_stats = bpf_map_lookup_elem(
                        &raw const STATS,
                        ptr::from_ref(&lru_stats_key).cast(),
                    );
                    if lru_stats.is_null() {
                        return 1;
                    }
                    if load8(pckt, 40) & (1 << 1) != 0 {
                        store64(
                            lru_stats,
                            8,
                            load64(lru_stats, 8).wrapping_add(1),
                        );
                    } else {
                        store64(
                            lru_stats,
                            0,
                            load64(lru_stats, 0).wrapping_add(1),
                        );
                    }
                }
                if !get_packet_dst(&mut dst, pckt, vip_info, is_ipv6, lru_map) {
                    return 1;
                }
                store64(data_stats, 0, load64(data_stats, 0).wrapping_add(1));
            }
        }
        let cval = bpf_map_lookup_elem(
            &raw const CTL_ARRAY,
            ptr::from_ref(&mac_addr_pos).cast(),
        );
        if cval.is_null() {
            return 1;
        }
        let packet = if load8(dst, 16) & (1 << 0) != 0 {
            if !encap_v6(
                xdp.cast(),
                cval,
                pckt,
                dst,
                u32::from(pkt_bytes),
                pulled,
            ) {
                return 1;
            }
            pulled
        } else {
            if !encap_v4(
                xdp.cast(),
                cval,
                pckt,
                dst,
                u32::from(pkt_bytes),
                pulled,
            ) {
                return 1;
            }
            pulled2
        };
        let vip_num = low32(load32(vip_info, 4));
        let data_stats = bpf_map_lookup_elem(
            &raw const STATS,
            ptr::from_ref(&vip_num).cast(),
        );
        if data_stats.is_null() {
            return 1;
        }
        store64(data_stats, 8, load64(data_stats, 8).wrapping_add(1));
        store64(
            data_stats,
            0,
            load64(data_stats, 0).wrapping_add(u64::from(pkt_bytes)),
        );
        let range = packet.as_mut_ptr_range();
        let data = range.start;
        let data_end = range.end;
        if data.wrapping_add(4) > data_end {
            return 1;
        }
        store32(data, 0, load32(dst, 0));
        1
    }

    #[inline(never)]
    fn balancer_ingress_v4(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
        pulled: &mut [u8],
        pulled2: &mut [u8],
    ) -> u64 {
        let range = packet.as_mut_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let eth = data;
        let nh_off: u32 = 14;
        if data.wrapping_add(14) > data_end {
            return 1;
        }
        let eth_proto = u32::from(low16(load16(eth, 12)).swap_bytes());
        if eth_proto == 0x0800 {
            let r0 = process_packet(
                data,
                u64::from(nh_off),
                data_end,
                false,
                ptr::from_ref(context),
                pulled,
                pulled2,
            );
            i64::from(r0).cast_unsigned()
        } else {
            1
        }
    }

    #[inline(never)]
    fn balancer_ingress_v6(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
        pulled: &mut [u8],
        pulled2: &mut [u8],
    ) -> u64 {
        let range = packet.as_mut_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let eth = data;
        let nh_off: u32 = 14;
        if data.wrapping_add(14) > data_end {
            return 1;
        }
        let eth_proto = u32::from(low16(load16(eth, 12)).swap_bytes());
        if eth_proto == 0x86DD {
            let r0 = process_packet(
                data,
                u64::from(nh_off),
                data_end,
                true,
                ptr::from_ref(context),
                pulled,
                pulled2,
            );
            i64::from(r0).cast_unsigned()
        } else {
            1
        }
    }

    pending!(balancer_ingress_v4, balancer_ingress_v6 => [LinuxSafe, XDP]);
};

/// `progs/xdp_synproxy_kern.c:822` and `:840`, `syncookie_xdp` and
/// `syncookie_tc`, over the arrays `values` (2 `__u64`) and
/// `allowed_ports` (`MAX_ALLOWED_PORTS` 8 `__u16`): `syncookie_part1`
/// dissects the frame (`tcp_dissect`: `XDP_DROP` (1) where the Ethernet
/// header, the IPv4 header (`ihl * 4` below 20, `version` other than 4) or
/// the IPv6 header (`version` other than 6) or the 20-byte TCP header passes
/// `data_end` or `doff * 4` falls below 20, `XDP_PASS` (2) for a protocol
/// other than TCP or another `h_proto`, `XDP_TX` (3) for a TCP segment, the
/// header pointers kept in `struct header_pointers`), looks the connection
/// up (`tcp_lookup`: `XDP_DROP` for an IPv4 fragment, the 12-byte or
/// 36-byte `struct bpf_sock_tuple` handed to `bpf_xdp_ct_lookup` or
/// `bpf_skb_ct_lookup` with the 12-byte `struct bpf_ct_opts___local`
/// (`netns_id` `BPF_F_CURRENT_NETNS`, `l4proto` 6), `XDP_PASS` for a
/// confirmed connection (`ct->status`, 128 of `struct nf_conn`, holding
/// `IPS_CONFIRMED` 8) after `bpf_ct_release`, `XDP_ABORTED` (0) for an error
/// other than `-ENOENT`), returns `XDP_DROP` unless exactly one of `syn` and
/// `ack` holds, and grows the packet to `TCP_MAXLEN` (60) bytes of TCP
/// header through `bpf_xdp_adjust_tail` or `bpf_skb_change_tail`
/// (`XDP_ABORTED` where it fails). `syncookie_part2` takes the header
/// pointers again from the packet the helper leaves (`XDP_ABORTED` where
/// `IPV4_MAXLEN` (60) bytes of IPv4 header or `TCP_MAXLEN` bytes of TCP
/// header pass `data_end` or `doff * 4` falls below 20) and answers
/// `syncookie_handle_syn` for `syn` and `syncookie_handle_ack` otherwise
/// (`XDP_DROP` for `rst` or a cookie `bpf_tcp_raw_check_syncookie_ipv4` or
/// `_ipv6` ends, `XDP_PASS` otherwise). `syncookie_handle_syn` returns
/// `XDP_DROP` for `fin` or `rst` and for a port `check_port_allowed` leaves
/// out (the zero-terminated `allowed_ports`), checks the IPv4 and TCP
/// checksums through `bpf_csum_diff`, `csum_fold`, `csum_tcpudp_magic` and
/// `csum_ipv6_magic` (`XDP_ABORTED` for a negative sum, `XDP_DROP` for a bad
/// checksum), takes the cookie of `bpf_tcp_raw_gen_syncookie_ipv4` or
/// `_ipv6`, parses the TCP options in `tscookie_init` (six `bpf_loop` steps
/// of `tscookie_tcpopt_parse_batch`, each seven `tscookie_tcpopt_parse` over
/// `struct tcpopt_context`, `next` answering null past `MAX_PACKET_OFF -
/// sz` or where `data + sz` reaches `data_end`; the window scale up to
/// `TCP_MAX_WSCALE` 14, the timestamp copied into `tsopt_buf[1]`, the SACK
/// flag; a cookie of `tcp_clock_ms() & ~TSMASK` with the scale, `TS_OPT_SACK`
/// and `TS_OPT_ECN` into `tsopt_buf[0]`), returns `XDP_ABORTED` where 14
/// bytes, the IP header and `TCP_MAXLEN` pass `data_end`, moves a TCP header
/// behind IPv4 options down (`__builtin_memmove`), writes the SYN-ACK
/// (`tcpv4_gen_synack` and `tcpv6_gen_synack` with the MSS, scale and TTL of
/// `values` at 0 or the defaults 1460, 1440, 7 and 64, `tcp_gen_synack` and
/// `tcp_mkoptions`), recomputes the checksums, sets the size through
/// `bpf_xdp_adjust_tail(ctx, new_pkt_size - old_pkt_size)` or
/// `bpf_skb_change_tail(ctx, new_pkt_size, 0)`, adds 1 to `values` at 1 and
/// returns `XDP_TX`. `syncookie_tc` maps `XDP_PASS` to `TC_ACT_OK` (0),
/// `XDP_TX` of the second part to `bpf_redirect(skb->ifindex, 0)` and every
/// other answer to `TC_ACT_SHOT` (2). The tool `xdp_synproxy.c`, which
/// `prog_tests/xdp_synproxy.c` runs through `SYS`, ends with "Error:
/// bpf_object__open_file" where `bpf_object__load(obj)` fails: the kernel
/// loads both programs.
const _: () = {
    static VALUES: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 2, 0);
    static ALLOWED_PORTS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 2, 8, 0);

    #[repr(C)]
    struct TcpoptContext {
        data: *const u8,
        data_end: *const u8,
        tsecr: *mut u8,
        wscale: u8,
        option_timestamp: bool,
        option_sack: bool,
        off: u32,
    }

    #[repr(C)]
    struct HeaderPointers {
        eth: *mut u8,
        ipv4: *mut u8,
        ipv6: *mut u8,
        tcp: *mut u8,
        tcp_len: u16,
    }

    #[inline(always)]
    fn swap_eth_addr(a: *mut u8, b: *mut u8) {
        let mut tmp = [0_u8; 6];
        let t = tmp.as_mut_ptr();
        for i in 0..6_isize {
            store8(t, i, load8(a, i));
        }
        for i in 0..6_isize {
            store8(a, i, load8(b, i));
        }
        for i in 0..6_isize {
            store8(b, i, load8(t, i));
        }
    }

    #[inline(always)]
    fn csum_fold(mut csum: u32) -> u16 {
        csum = (csum & 0xffff) + (csum >> 16);
        csum = (csum & 0xffff) + (csum >> 16);
        low16(u64::from(!csum))
    }

    #[inline(always)]
    fn csum_tcpudp_magic(
        saddr: u32,
        daddr: u32,
        len: u32,
        proto: u8,
        csum: u32,
    ) -> u16 {
        let mut s = u64::from(csum);
        s += u64::from(saddr);
        s += u64::from(daddr);
        s += u64::from(u32::from(proto).wrapping_add(len) << 8);
        s = (s & 0xffffffff) + (s >> 32);
        s = (s & 0xffffffff) + (s >> 32);
        csum_fold(low32(s))
    }

    #[inline(always)]
    fn csum_ipv6_magic(
        saddr: *const u8,
        daddr: *const u8,
        len: u32,
        proto: u8,
        csum: u32,
    ) -> u16 {
        let mut sum = u64::from(csum);
        for i in 0..4_isize {
            sum += load32(saddr, 4 * i);
        }
        for i in 0..4_isize {
            sum += load32(daddr, 4 * i);
        }
        sum += u64::from(len.to_be());
        sum += u64::from(u32::from(proto).to_be());
        sum = (sum & 0xffffffff) + (sum >> 32);
        sum = (sum & 0xffffffff) + (sum >> 32);
        csum_fold(low32(sum))
    }

    #[inline(always)]
    fn tcp_clock_ms() -> u32 {
        low32(bpf_ktime_get_ns() / (1000000000 / 1000))
    }

    #[inline(always)]
    fn next(ctx: &mut TcpoptContext, sz: u32) -> *const u8 {
        let off = u64::from(ctx.off);
        if off > u64::from(0xffff_u32.wrapping_sub(sz)) {
            return ptr::null();
        }
        let data = ctx.data.wrapping_add(offset(off));
        if data.wrapping_add(offset(u64::from(sz))) >= ctx.data_end {
            return ptr::null();
        }
        ctx.off = ctx.off.wrapping_add(sz);
        data
    }

    #[inline(never)]
    fn tscookie_tcpopt_parse(ctx: &mut TcpoptContext) -> i32 {
        let off = ctx.off;
        let opcode = next(ctx, 1);
        if opcode.is_null() {
            return 1;
        }
        if load8(opcode, 0) == 0 {
            return 1;
        }
        if load8(opcode, 0) == 1 {
            return 0;
        }
        let opsize = next(ctx, 1);
        if opsize.is_null() || load8(opsize, 0) < 2 {
            return 1;
        }
        match load8(opcode, 0) {
            3 => {
                let wscale = next(ctx, 1);
                if wscale.is_null() {
                    return 1;
                }
                if load8(opsize, 0) == 3 {
                    ctx.wscale = low8(load8(wscale, 0).min(14));
                }
            }
            8 => {
                let tsecr = next(ctx, 4);
                if tsecr.is_null() {
                    return 1;
                }
                if load8(opsize, 0) == 10 {
                    ctx.option_timestamp = true;
                    store32(ctx.tsecr, 0, load32(tsecr, 0));
                }
            }
            4 => {
                if load8(opsize, 0) == 2 {
                    ctx.option_sack = true;
                }
            }
            _ => {}
        }
        ctx.off = off.wrapping_add(low32(load8(opsize, 0)));
        0
    }

    extern "C" fn tscookie_tcpopt_parse_batch(
        _index: u64,
        context: *mut u8,
    ) -> i64 {
        // SAFETY: `context` names the `struct tcpopt_context` of
        // `tscookie_init`, which `bpf_loop` hands to every step.
        let ctx = unsafe { &mut *context.cast::<TcpoptContext>() };
        for _i in 0..7 {
            if tscookie_tcpopt_parse(ctx) != 0 {
                return 1;
            }
        }
        0
    }

    #[inline(always)]
    fn tscookie_init(
        tcp_header: *const u8,
        _tcp_len: u16,
        tsval: *mut u8,
        tsecr: *mut u8,
        data: *const u8,
        data_end: *const u8,
    ) -> bool {
        let mut loop_ctx = TcpoptContext {
            data,
            data_end,
            tsecr,
            wscale: 0xf,
            option_timestamp: false,
            option_sack: false,
            off: low32(
                address(tcp_header.wrapping_add(20))
                    .wrapping_sub(address(data)),
            ),
        };
        bpf_loop(
            6,
            tscookie_tcpopt_parse_batch,
            (&raw mut loop_ctx).cast(),
            0,
        );
        if !loop_ctx.option_timestamp {
            return false;
        }
        let mut cookie = tcp_clock_ms() & !((1_u32 << 6) - 1);
        cookie |= u32::from(loop_ctx.wscale) & 0xf;
        if loop_ctx.option_sack {
            cookie |= 1 << 4;
        }
        if (load8(tcp_header, 13) >> 6) & 1 != 0
            && (load8(tcp_header, 13) >> 7) & 1 != 0
        {
            cookie |= 1 << 5;
        }
        store32(tsval, 0, u64::from(cookie.to_be()));
        true
    }

    #[inline(always)]
    fn values_get_tcpipopts(
        mss: &mut u16,
        wscale: &mut u8,
        ttl: &mut u8,
        ipv6: bool,
    ) {
        let key = 0_u32;
        let value =
            bpf_map_lookup_elem(&raw const VALUES, ptr::from_ref(&key).cast());
        if !value.is_null() && load64(value, 0) != 0 {
            if ipv6 {
                *mss = low16((load64(value, 0) >> 32) & 0xffff);
            } else {
                *mss = low16(load64(value, 0) & 0xffff);
            }
            *wscale = low8((load64(value, 0) >> 16) & 0xf);
            *ttl = low8((load64(value, 0) >> 24) & 0xff);
            return;
        }
        *mss = if ipv6 { 1440 } else { 1460 };
        *wscale = 7;
        *ttl = 64;
    }

    #[inline(always)]
    fn values_inc_synacks() {
        let key = 1_u32;
        let value =
            bpf_map_lookup_elem(&raw const VALUES, ptr::from_ref(&key).cast());
        if !value.is_null() {
            unsafe { AtomicU64::from_ptr(value.cast()) }.fetch_add(1, Relaxed);
        }
    }

    #[inline(always)]
    fn check_port_allowed(port: u16) -> bool {
        for i in 0..8_u32 {
            let key = i;
            let value = bpf_map_lookup_elem(
                &raw const ALLOWED_PORTS,
                ptr::from_ref(&key).cast(),
            );
            if value.is_null() {
                break;
            }
            if load16(value, 0) == 0 {
                break;
            }
            if load16(value, 0) == u64::from(port) {
                return true;
            }
        }
        false
    }

    #[inline(always)]
    fn tcp_dissect(
        data: *mut u8,
        data_end: *const u8,
        hdr: &mut HeaderPointers,
    ) -> i32 {
        hdr.eth = data;
        if hdr.eth.wrapping_add(14).cast_const() > data_end {
            return 1;
        }
        match low16(load16(hdr.eth, 12)).swap_bytes() {
            0x0800 => {
                hdr.ipv6 = ptr::null_mut();
                hdr.ipv4 = hdr.eth.wrapping_add(14);
                if hdr.ipv4.wrapping_add(20).cast_const() > data_end {
                    return 1;
                }
                if (load8(hdr.ipv4, 0) & 0xf) * 4 < 20 {
                    return 1;
                }
                if load8(hdr.ipv4, 0) >> 4 != 4 {
                    return 1;
                }
                if load8(hdr.ipv4, 9) != 6 {
                    return 2;
                }
                hdr.tcp = hdr
                    .ipv4
                    .wrapping_add(offset((load8(hdr.ipv4, 0) & 0xf) * 4));
            }
            0x86DD => {
                hdr.ipv4 = ptr::null_mut();
                hdr.ipv6 = hdr.eth.wrapping_add(14);
                if hdr.ipv6.wrapping_add(40).cast_const() > data_end {
                    return 1;
                }
                if load8(hdr.ipv6, 0) >> 4 != 6 {
                    return 1;
                }
                if load8(hdr.ipv6, 6) != 6 {
                    return 2;
                }
                hdr.tcp = hdr.ipv6.wrapping_add(40);
            }
            _ => return 2,
        }
        if hdr.tcp.wrapping_add(20).cast_const() > data_end {
            return 1;
        }
        hdr.tcp_len = low16((load8(hdr.tcp, 12) >> 4) * 4);
        if hdr.tcp_len < 20 {
            return 1;
        }
        3
    }

    #[inline(always)]
    fn probe<T>(pointer: *const T, off: usize, size: u32) -> u64 {
        let mut word = 0_u64;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut word).cast(),
            u64::from(size),
            field_of(pointer, off),
        );
        word
    }

    #[inline(always)]
    fn tcp_lookup<C>(ctx: *const C, hdr: &HeaderPointers, xdp: bool) -> i32 {
        let ctx = ctx.cast::<u8>();
        let mut ct_lookup_opts = [0_u8; 12];
        let o = ct_lookup_opts.as_mut_ptr();
        store32(o, 0, (-1_i32).cast_unsigned().into());
        store8(o, 8, 6);
        let mut tup = [0_u8; 36];
        let t = tup.as_mut_ptr();
        let tup_size: u32;
        if !hdr.ipv4.is_null() {
            if load16(hdr.ipv4, 6) & u64::from((0x2000_u16 | 0x1fff).to_be())
                != 0
            {
                return 1;
            }
            store32(t, 0, load32(hdr.ipv4, 12));
            store32(t, 4, load32(hdr.ipv4, 16));
            store16(t, 8, load16(hdr.tcp, 0));
            store16(t, 10, load16(hdr.tcp, 2));
            tup_size = 12;
        } else if !hdr.ipv6.is_null() {
            for i in 0..4_isize {
                store32(t, 4 * i, load32(hdr.ipv6, 8 + 4 * i));
                store32(t, 16 + 4 * i, load32(hdr.ipv6, 24 + 4 * i));
            }
            store16(t, 32, load16(hdr.tcp, 0));
            store16(t, 34, load16(hdr.tcp, 2));
            tup_size = 36;
        } else {
            return 0;
        }
        let ct = if xdp {
            bpf_xdp_ct_lookup(ctx, t, u64::from(tup_size), o, 12)
        } else {
            bpf_skb_ct_lookup(ctx, t, u64::from(tup_size), o, 12)
        };
        if let Some(ct) = ct {
            let status = probe(ct.as_ptr(), field!(NfConn, status), 8);
            bpf_ct_release(ct);
            if status & 8 != 0 {
                return 2;
            }
        } else if low32(load32(o, 4)).cast_signed() != -2 {
            return 0;
        }
        3
    }

    #[inline(always)]
    fn tcp_mkoptions(
        buf: *mut u8,
        tsopt: *const u8,
        mss: u16,
        wscale: u8,
    ) -> u8 {
        let start = buf;
        let mut buf = buf;
        store32(
            buf,
            0,
            u64::from(((2_u32 << 24) | (4 << 16) | u32::from(mss)).to_be()),
        );
        buf = buf.wrapping_add(4);
        if tsopt.is_null() {
            return low8(address(buf).wrapping_sub(address(start)) / 4);
        }
        if load32(tsopt, 0) & u64::from((1_u32 << 4).to_be()) != 0 {
            store32(
                buf,
                0,
                u64::from(((4_u32 << 24) | (2 << 16) | (8 << 8) | 10).to_be()),
            );
        } else {
            store32(
                buf,
                0,
                u64::from(((1_u32 << 24) | (1 << 16) | (8 << 8) | 10).to_be()),
            );
        }
        buf = buf.wrapping_add(4);
        store32(buf, 0, load32(tsopt, 0));
        buf = buf.wrapping_add(4);
        store32(buf, 0, load32(tsopt, 4));
        buf = buf.wrapping_add(4);
        if load32(tsopt, 0) & u64::from(0xf_u32.to_be())
            != u64::from(0xf_u32.to_be())
        {
            store32(
                buf,
                0,
                u64::from(
                    ((1_u32 << 24) | (3 << 16) | (3 << 8) | u32::from(wscale))
                        .to_be(),
                ),
            );
            buf = buf.wrapping_add(4);
        }
        low8(address(buf).wrapping_sub(address(start)) / 4)
    }

    #[inline(always)]
    fn tcp_gen_synack(
        tcp_header: *mut u8,
        cookie: u32,
        tsopt: *const u8,
        mss: u16,
        wscale: u8,
    ) {
        store32(
            tcp_header,
            12,
            u64::from(0x0002_0000_u32.to_be() | 0x0010_0000_u32.to_be()),
        );
        if !tsopt.is_null()
            && load32(tsopt, 0) & u64::from((1_u32 << 5).to_be()) != 0
        {
            store32(
                tcp_header,
                12,
                load32(tcp_header, 12) | u64::from(0x0040_0000_u32.to_be()),
            );
        }
        store8(tcp_header, 12, (load8(tcp_header, 12) & 0x0f) | (5 << 4));
        let tmp = load16(tcp_header, 0);
        store16(tcp_header, 0, load16(tcp_header, 2));
        store16(tcp_header, 2, tmp);
        store32(
            tcp_header,
            8,
            u64::from(
                low32(load32(tcp_header, 4))
                    .swap_bytes()
                    .wrapping_add(1)
                    .to_be(),
            ),
        );
        store32(tcp_header, 4, u64::from(cookie.to_be()));
        store16(tcp_header, 14, 0);
        store16(tcp_header, 18, 0);
        store16(tcp_header, 16, 0);
        let tcp_options = tcp_header.wrapping_add(20);
        let n = tcp_mkoptions(tcp_options, tsopt, mss, wscale);
        let doff = ((load8(tcp_header, 12) >> 4) + u64::from(n)) & 0xf;
        store8(tcp_header, 12, (load8(tcp_header, 12) & 0x0f) | (doff << 4));
    }

    #[inline(always)]
    fn tcpv4_gen_synack(
        hdr: &mut HeaderPointers,
        cookie: u32,
        tsopt: *const u8,
    ) {
        let mut wscale: u8 = 0;
        let mut mss: u16 = 0;
        let mut ttl: u8 = 0;
        values_get_tcpipopts(&mut mss, &mut wscale, &mut ttl, false);
        swap_eth_addr(hdr.eth.wrapping_add(6), hdr.eth);
        let tmp = load32(hdr.ipv4, 12);
        store32(hdr.ipv4, 12, load32(hdr.ipv4, 16));
        store32(hdr.ipv4, 16, tmp);
        store16(hdr.ipv4, 10, 0);
        store8(hdr.ipv4, 1, 0);
        store16(hdr.ipv4, 4, 0);
        store8(hdr.ipv4, 8, u64::from(ttl));
        tcp_gen_synack(hdr.tcp, cookie, tsopt, mss, wscale);
        hdr.tcp_len = low16((load8(hdr.tcp, 12) >> 4) * 4);
        store16(
            hdr.ipv4,
            2,
            u64::from(low16(20 + u64::from(hdr.tcp_len)).to_be()),
        );
    }

    #[inline(always)]
    fn tcpv6_gen_synack(
        hdr: &mut HeaderPointers,
        cookie: u32,
        tsopt: *const u8,
    ) {
        let mut wscale: u8 = 0;
        let mut mss: u16 = 0;
        let mut ttl: u8 = 0;
        values_get_tcpipopts(&mut mss, &mut wscale, &mut ttl, true);
        swap_eth_addr(hdr.eth.wrapping_add(6), hdr.eth);
        for i in 0..4_isize {
            let tmp = load32(hdr.ipv6, 8 + 4 * i);
            store32(hdr.ipv6, 8 + 4 * i, load32(hdr.ipv6, 24 + 4 * i));
            store32(hdr.ipv6, 24 + 4 * i, tmp);
        }
        store32(hdr.ipv6, 0, u64::from(0x60000000_u32.to_be()));
        store8(hdr.ipv6, 7, u64::from(ttl));
        tcp_gen_synack(hdr.tcp, cookie, tsopt, mss, wscale);
        hdr.tcp_len = low16((load8(hdr.tcp, 12) >> 4) * 4);
        store16(hdr.ipv6, 4, u64::from(hdr.tcp_len.to_be()));
    }

    #[inline(always)]
    fn syncookie_handle_syn<C>(
        hdr: &mut HeaderPointers,
        ctx: *const C,
        data: *mut u8,
        data_end: *const u8,
        xdp: bool,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let mut tsopt: *const u8 = ptr::null();
        let mut tsopt_buf = [0_u8; 8];
        let tb = tsopt_buf.as_mut_ptr();
        let ip_len: u16;
        let mut value: i64;
        if (load8(hdr.tcp, 13) & 1) != 0 || (load8(hdr.tcp, 13) >> 2) & 1 != 0 {
            return 1;
        }
        if !check_port_allowed(low16(load16(hdr.tcp, 2)).swap_bytes()) {
            return 1;
        }
        if !hdr.ipv4.is_null() {
            value = bpf_csum_diff(
                ptr::null(),
                0,
                hdr.ipv4,
                u64::from(low32((load8(hdr.ipv4, 0) & 0xf) * 4)),
                0,
            )
            .cast_signed();
            if value < 0 {
                return 0;
            }
            if csum_fold(low32(value.cast_unsigned())) != 0 {
                return 1;
            }
            value = bpf_csum_diff(
                ptr::null(),
                0,
                hdr.tcp,
                u64::from(u32::from(hdr.tcp_len)),
                0,
            )
            .cast_signed();
            if value < 0 {
                return 0;
            }
            if csum_tcpudp_magic(
                low32(load32(hdr.ipv4, 12)),
                low32(load32(hdr.ipv4, 16)),
                u32::from(hdr.tcp_len),
                6,
                low32(value.cast_unsigned()),
            ) != 0
            {
                return 1;
            }
            ip_len = 20;
            value = bpf_tcp_raw_gen_syncookie_ipv4(
                hdr.ipv4,
                hdr.tcp,
                u64::from(u32::from(hdr.tcp_len)),
            )
            .cast_signed();
        } else if !hdr.ipv6.is_null() {
            value = bpf_csum_diff(
                ptr::null(),
                0,
                hdr.tcp,
                u64::from(u32::from(hdr.tcp_len)),
                0,
            )
            .cast_signed();
            if value < 0 {
                return 0;
            }
            if csum_ipv6_magic(
                hdr.ipv6.wrapping_add(8),
                hdr.ipv6.wrapping_add(24),
                u32::from(hdr.tcp_len),
                6,
                low32(value.cast_unsigned()),
            ) != 0
            {
                return 1;
            }
            ip_len = 40;
            value = bpf_tcp_raw_gen_syncookie_ipv6(
                hdr.ipv6,
                hdr.tcp,
                u64::from(u32::from(hdr.tcp_len)),
            )
            .cast_signed();
        } else {
            return 0;
        }
        if value < 0 {
            return 0;
        }
        let cookie = low32(value.cast_unsigned());
        if tscookie_init(
            hdr.tcp,
            hdr.tcp_len,
            tb,
            tb.wrapping_add(4),
            data,
            data_end,
        ) {
            tsopt = tb;
        }
        if data
            .wrapping_add(14 + usize::from(ip_len) + 60)
            .cast_const()
            > data_end
        {
            return 0;
        }
        if !hdr.ipv4.is_null() {
            if (load8(hdr.ipv4, 0) & 0xf) * 4 > 20 {
                let new_tcp_header = data.wrapping_add(14 + 20);
                let mut moved = [0_u8; 20];
                for i in 0..20_isize {
                    store8(moved.as_mut_ptr(), i, load8(hdr.tcp, i));
                }
                for i in 0..20_isize {
                    store8(new_tcp_header, i, load8(moved.as_ptr(), i));
                }
                hdr.tcp = new_tcp_header;
                store8(hdr.ipv4, 0, (load8(hdr.ipv4, 0) & 0xf0) | (20 / 4));
            }
            tcpv4_gen_synack(hdr, cookie, tsopt);
        } else if !hdr.ipv6.is_null() {
            tcpv6_gen_synack(hdr, cookie, tsopt);
        } else {
            return 0;
        }
        store16(hdr.tcp, 16, 0);
        value = bpf_csum_diff(
            ptr::null(),
            0,
            hdr.tcp,
            u64::from(u32::from(hdr.tcp_len)),
            0,
        )
        .cast_signed();
        if value < 0 {
            return 0;
        }
        if !hdr.ipv4.is_null() {
            store16(
                hdr.tcp,
                16,
                u64::from(csum_tcpudp_magic(
                    low32(load32(hdr.ipv4, 12)),
                    low32(load32(hdr.ipv4, 16)),
                    u32::from(hdr.tcp_len),
                    6,
                    low32(value.cast_unsigned()),
                )),
            );
            store16(hdr.ipv4, 10, 0);
            value =
                bpf_csum_diff(ptr::null(), 0, hdr.ipv4, 20, 0).cast_signed();
            if value < 0 {
                return 0;
            }
            store16(
                hdr.ipv4,
                10,
                u64::from(csum_fold(low32(value.cast_unsigned()))),
            );
        } else if !hdr.ipv6.is_null() {
            store16(
                hdr.tcp,
                16,
                u64::from(csum_ipv6_magic(
                    hdr.ipv6.wrapping_add(8),
                    hdr.ipv6.wrapping_add(24),
                    u32::from(hdr.tcp_len),
                    6,
                    low32(value.cast_unsigned()),
                )),
            );
        } else {
            return 0;
        }
        let old_pkt_size = low32(address(data_end).wrapping_sub(address(data)));
        let new_pkt_size =
            low32(14 + u64::from(ip_len) + (load8(hdr.tcp, 12) >> 4) * 4);
        if xdp {
            if bpf_xdp_adjust_tail(
                ctx,
                i64::from(
                    new_pkt_size.wrapping_sub(old_pkt_size).cast_signed(),
                )
                .cast_unsigned(),
            )
            .cast_signed()
                != 0
            {
                return 0;
            }
        } else if bpf_skb_change_tail(ctx, u64::from(new_pkt_size), 0)
            .cast_signed()
            != 0
        {
            return 0;
        }
        values_inc_synacks();
        3
    }

    #[inline(always)]
    fn syncookie_handle_ack(hdr: &HeaderPointers) -> i32 {
        if (load8(hdr.tcp, 13) >> 2) & 1 != 0 {
            return 1;
        }
        let err = if !hdr.ipv4.is_null() {
            low32(
                bpf_tcp_raw_check_syncookie_ipv4(hdr.ipv4, hdr.tcp)
                    .cast_signed()
                    .cast_unsigned(),
            )
            .cast_signed()
        } else if !hdr.ipv6.is_null() {
            low32(
                bpf_tcp_raw_check_syncookie_ipv6(hdr.ipv6, hdr.tcp)
                    .cast_signed()
                    .cast_unsigned(),
            )
            .cast_signed()
        } else {
            return 0;
        };
        if err != 0 {
            return 1;
        }
        2
    }

    #[inline(always)]
    fn syncookie_part1<C>(
        ctx: *const C,
        data: *mut u8,
        data_end: *const u8,
        hdr: &mut HeaderPointers,
        xdp: bool,
    ) -> i32 {
        let ret = tcp_dissect(data, data_end, hdr);
        if ret != 3 {
            return ret;
        }
        let ret = tcp_lookup(ctx, hdr, xdp);
        if ret != 3 {
            return ret;
        }
        if (((load8(hdr.tcp, 13) >> 1) & 1) ^ ((load8(hdr.tcp, 13) >> 4) & 1))
            != 1
        {
            return 1;
        }
        if xdp {
            if bpf_xdp_adjust_tail(
                ctx.cast(),
                i64::from(60 - i32::from(hdr.tcp_len)).cast_unsigned(),
            )
            .cast_signed()
                != 0
            {
                return 0;
            }
        } else {
            let old_len = address(data_end).wrapping_sub(address(data));
            let len = old_len
                .wrapping_add(60)
                .wrapping_sub(u64::from(hdr.tcp_len));
            if bpf_skb_change_tail(ctx.cast(), u64::from(low32(len)), 0)
                .cast_signed()
                != 0
            {
                return 0;
            }
        }
        3
    }

    #[inline(always)]
    fn syncookie_part2<C>(
        ctx: *const C,
        data: *mut u8,
        data_end: *const u8,
        hdr: &mut HeaderPointers,
        xdp: bool,
    ) -> i32 {
        if !hdr.ipv4.is_null() {
            hdr.eth = data;
            hdr.ipv4 = hdr.eth.wrapping_add(14);
            if hdr.ipv4.wrapping_add(60).cast_const() > data_end {
                return 0;
            }
            hdr.tcp = hdr
                .ipv4
                .wrapping_add(offset((load8(hdr.ipv4, 0) & 0xf) * 4));
        } else if !hdr.ipv6.is_null() {
            hdr.eth = data;
            hdr.ipv6 = hdr.eth.wrapping_add(14);
            hdr.tcp = hdr.ipv6.wrapping_add(40);
        } else {
            return 0;
        }
        if hdr.tcp.wrapping_add(60).cast_const() > data_end {
            return 0;
        }
        hdr.tcp_len = low16((load8(hdr.tcp, 12) >> 4) * 4);
        if hdr.tcp_len < 20 {
            return 0;
        }
        if (load8(hdr.tcp, 13) >> 1) & 1 != 0 {
            syncookie_handle_syn(hdr, ctx, data, data_end, xdp)
        } else {
            syncookie_handle_ack(hdr)
        }
    }

    #[inline(never)]
    fn syncookie_xdp(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
        pulled: &mut [u8],
    ) -> u64 {
        let ctx = ptr::from_ref(context);
        let range = packet.as_mut_ptr_range();
        let mut hdr = HeaderPointers {
            eth: ptr::null_mut(),
            ipv4: ptr::null_mut(),
            ipv6: ptr::null_mut(),
            tcp: ptr::null_mut(),
            tcp_len: 0,
        };
        let ret = syncookie_part1(ctx, range.start, range.end, &mut hdr, true);
        if ret != 3 {
            return i64::from(ret).cast_unsigned();
        }
        let range = pulled.as_mut_ptr_range();
        let ret = syncookie_part2(ctx, range.start, range.end, &mut hdr, true);
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn syncookie_tc(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
        pulled: &mut [u8],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_mut_ptr_range();
        let mut hdr = HeaderPointers {
            eth: ptr::null_mut(),
            ipv4: ptr::null_mut(),
            ipv6: ptr::null_mut(),
            tcp: ptr::null_mut(),
            tcp_len: 0,
        };
        let ret = syncookie_part1(
            ptr::from_ref(context),
            range.start,
            range.end,
            &mut hdr,
            false,
        );
        if ret != 3 {
            return if ret == 2 { 0 } else { 2 };
        }
        let range = pulled.as_mut_ptr_range();
        let ret = syncookie_part2(
            ptr::from_ref(context),
            range.start,
            range.end,
            &mut hdr,
            false,
        );
        match ret {
            2 => 0,
            3 => bpf_redirect(u64::from(low32(load32(skb, 40))), 0),
            _ => 2,
        }
    }

    pending!(syncookie_xdp, syncookie_tc => [LinuxSafe, XDP]);
};

/// `progs/test_tc_tunnel.c:444` to `:766`, the eighteen encapsulation
/// programs `__encap_ipip_none`, `__encap_gre_none`, `__encap_gre_mpls`,
/// `__encap_gre_eth`, `__encap_udp_none`, `__encap_udp_mpls`,
/// `__encap_udp_eth`, `__encap_vxlan_eth`, `__encap_sit_none`,
/// `__encap_ip6tnl_none`, `__encap_ipip6_none`, `__encap_ip6gre_none`,
/// `__encap_ip6gre_mpls`, `__encap_ip6gre_eth`, `__encap_ip6udp_none`,
/// `__encap_ip6udp_mpls`, `__encap_ip6udp_eth` and `__encap_ip6vxlan_eth`,
/// and `decap_f`: each `tc` program returns `TC_ACT_OK` (0) unless
/// `skb->protocol` (16) is `__bpf_constant_htons(ETH_P_IP)` (or `ETH_P_IPV6`
/// for the IPv6 and `sit` tunnels). `__encap_ipv4` loads the inner IPv4
/// header through `bpf_skb_load_bytes` at `ETH_HLEN` (or the IPv6 header,
/// from which it derives an IPv4 header with `192.168.1.1` and `192.168.1.2`
/// for `IPPROTO_IPV6`), returns `TC_ACT_OK` for a failed load, an `ihl`
/// other than 5, a protocol other than TCP or a TCP `dest` other than
/// `cfg_port` (8000), builds the packed 50-byte `struct v4hdr` (the outer
/// IPv4 header, the GRE header with `bpf_htons(l2_proto)` or the UDP header
/// from `cfg_udp_src` (20000) to `UDP_PORT` (5555), `MPLS_OVER_UDP_PORT`
/// (6635), `ETH_OVER_UDP_PORT` (7777) or `VXLAN_UDP_PORT` (8472), then the
/// MPLS label `__bpf_constant_htonl(1000 << 12 | MPLS_LS_S_MASK | 0xff)`, or
/// the VXLAN header `bpf_htonl(1 << 27)`, `bpf_htonl(1 << 8)` and the inner
/// Ethernet header loaded at 0), grows the room through
/// `bpf_skb_adjust_room(skb, olen, BPF_ADJ_ROOM_MAC, flags)` with
/// `BPF_F_ADJ_ROOM_FIXED_GSO | BPF_F_ADJ_ROOM_ENCAP_L3_IPV4`, the L4 flag,
/// `BPF_F_ADJ_ROOM_ENCAP_L2(l2_len)` and `BPF_F_ADJ_ROOM_ENCAP_L2_ETH`,
/// writes the outer header with its checksum (`set_ipv4_csum`, ten 16-bit
/// words) through `bpf_skb_store_bytes(skb, ETH_HLEN, &h_outer, olen,
/// BPF_F_INVALIDATE_HASH)` and rewrites `h_proto` for `sit`, returning
/// `TC_ACT_SHOT` (2) where a helper fails; `__encap_ipv6` does the same over
/// the packed 70-byte `struct v6hdr` with `BPF_F_ADJ_ROOM_ENCAP_L3_IPV6`;
/// `encap_ipv6_ipip6` writes a zeroed IPv6 header (`fd::1` to `fd::2`,
/// `hop_limit` from `ttl`, `payload_len` from `tot_len`, `IPPROTO_IPIP`) in
/// front of the IPv4 packet. `decap_f` loads the outer header in
/// `decap_ipv4` (`ihl` 5) or `decap_ipv6` and `decap_internal` strips it
/// through `bpf_skb_adjust_room(skb, -olen, BPF_ADJ_ROOM_MAC, flags)` with
/// the decapsulation flags (`DECAP_L3_IPV4` 0x80, `DECAP_L3_IPV6` 0x100,
/// `DECAP_L4_GRE` 0x200, `DECAP_L4_UDP` 0x400, `DECAP_IPXIP4` 0x800,
/// `DECAP_IPXIP6` 0x1000, each `bpf_core_enum_value_exists` the kernel BTF
/// resolves to 1), the lengths of a destination option header, a GRE header
/// with its MPLS or Ethernet payload or a UDP header with its payload, then
/// reads `gso_size` (4) and `gso_type` (24) of the `struct skb_shared_info`
/// at `kskb->head + kskb->end` (`bpf_core_cast`) and `kskb->encapsulation`
/// (bit 6 of byte 130) and returns `TC_ACT_SHOT` where they disagree with
/// the flags. `prog_tests/test_tc_tunnel.c` states `ASSERT_OK_PTR(skel,
/// "skel open and load")` on `test_tc_tunnel__open_and_load()`: the kernel
/// loads the nineteen programs.
const _: () = {
    const MPLS_LABEL: u32 = ((1000_u32 << 12) | 0x0000_0100 | 0xff).to_be();

    #[inline(always)]
    fn set_ipv4_csum(iph: *mut u8) {
        let mut csum: u32 = 0;
        store16(iph, 10, 0);
        for i in 0..10_isize {
            csum = csum.wrapping_add(low32(load16(iph, 2 * i)));
        }
        store16(
            iph,
            10,
            u64::from(!low16(u64::from((csum & 0xffff) + (csum >> 16)))),
        );
    }

    #[inline(always)]
    fn encap_l2(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        h_outer: *mut u8,
        olen: i32,
        l2_proto: u16,
        ext_proto: u16,
        flags: &mut u64,
    ) -> bool {
        let skb = skb.cast::<u8>();
        let mut l2_hdr =
            h_outer.wrapping_add(offset(i64::from(olen).cast_unsigned()));
        match l2_proto {
            0x8847 => store32(l2_hdr, 0, u64::from(MPLS_LABEL)),
            0x6558 => {
                *flags |= 1 << 6;
                if ext_proto & 0x1 != 0 {
                    store32(l2_hdr, 0, u64::from((1_u32 << 27).to_be()));
                    store32(l2_hdr, 4, u64::from((1_u32 << 8).to_be()));
                    l2_hdr = l2_hdr.wrapping_add(8);
                }
                if bpf_skb_load_bytes(skb, 0, l2_hdr, 14).cast_signed() != 0 {
                    return false;
                }
            }
            _ => {}
        }
        true
    }

    #[inline(always)]
    fn l2_len_of(l2_proto: u16, ext_proto: u16, udp_dst: &mut u16) -> i32 {
        match l2_proto {
            0x8847 => {
                *udp_dst = 6635;
                4
            }
            0x6558 => {
                if ext_proto & 0x1 != 0 {
                    *udp_dst = 8472;
                    14 + 8
                } else {
                    *udp_dst = 7777;
                    14
                }
            }
            _ => 0,
        }
    }

    #[inline(always)]
    fn __encap_ipv4(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        encap_proto: u8,
        l2_proto: u16,
        ext_proto: u16,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let mut iph_inner = [0_u8; 20];
        let ii = iph_inner.as_mut_ptr();
        let mut udp_dst: u16 = 5555;
        let mut h_outer = [0_u8; 50];
        let h = h_outer.as_mut_ptr();
        let mut tcph = [0_u8; 20];
        let tcp_off: i32;
        if encap_proto == 41 {
            let saddr: u32 = (192 << 24) | (168 << 16) | (1 << 8) | 1;
            let daddr: u32 = (192 << 24) | (168 << 16) | (1 << 8) | 2;
            let mut iph6_inner = [0_u8; 40];
            let i6 = iph6_inner.as_mut_ptr();
            if bpf_skb_load_bytes(skb, 14, i6, 40).cast_signed() < 0 {
                return 0;
            }
            store8(ii, 0, (load8(ii, 0) & 0x0f) | (4 << 4));
            store8(ii, 0, (load8(ii, 0) & 0xf0) | 5);
            store16(
                ii,
                2,
                u64::from(
                    low16(40 + u64::from(low16(load16(i6, 4)).swap_bytes()))
                        .to_be(),
                ),
            );
            store8(ii, 8, load8(i6, 7).wrapping_sub(1));
            store8(ii, 9, load8(i6, 6));
            store32(ii, 12, u64::from(saddr.to_be()));
            store32(ii, 16, u64::from(daddr.to_be()));
            tcp_off = 40;
        } else {
            if bpf_skb_load_bytes(skb, 14, ii, 20).cast_signed() < 0 {
                return 0;
            }
            tcp_off = 20;
        }
        if load8(ii, 0) & 0xf != 5 || load8(ii, 9) != 6 {
            return 0;
        }
        if bpf_skb_load_bytes(
            skb,
            u64::from((14 + tcp_off).cast_unsigned()),
            tcph.as_mut_ptr(),
            20,
        )
        .cast_signed()
            < 0
        {
            return 0;
        }
        if load16(tcph.as_ptr(), 2) != u64::from(8000_u16.to_be()) {
            return 0;
        }
        let mut olen: i32 = 20;
        let mut flags: u64 = (1 << 0) | (1 << 1);
        let l2_len = l2_len_of(l2_proto, ext_proto, &mut udp_dst);
        flags |= (i64::from(l2_len).cast_unsigned() & 0xff) << 56;
        match encap_proto {
            47 => {
                flags |= 1 << 3;
                olen += 4;
                store16(h, 22, u64::from(l2_proto.to_be()));
                store16(h, 20, 0);
            }
            17 => {
                flags |= 1 << 4;
                olen += 8;
                store16(h, 20, u64::from(20000_u16.to_be()));
                store16(h, 22, u64::from(udp_dst.to_be()));
                store16(h, 26, 0);
                let len = u64::from(low16(load16(ii, 2)).swap_bytes())
                    + 8
                    + i64::from(l2_len).cast_unsigned();
                store16(h, 24, u64::from(low16(len).to_be()));
            }
            4 | 41 => {}
            _ => return 0,
        }
        if !encap_l2(skb.cast(), h, olen, l2_proto, ext_proto, &mut flags) {
            return 2;
        }
        olen += l2_len;
        if bpf_skb_adjust_room(skb, i64::from(olen).cast_unsigned(), 1, flags)
            .cast_signed()
            != 0
        {
            return 2;
        }
        for i in 0..20_isize {
            store8(h, i, load8(ii, i));
        }
        store16(
            h,
            2,
            u64::from(
                low16(
                    i64::from(olen).cast_unsigned()
                        + u64::from(low16(load16(h, 2)).swap_bytes()),
                )
                .to_be(),
            ),
        );
        store8(h, 9, u64::from(encap_proto));
        set_ipv4_csum(h);
        if bpf_skb_store_bytes(
            skb,
            14,
            h,
            u64::from(olen.cast_unsigned()),
            1 << 1,
        )
        .cast_signed()
            < 0
        {
            return 2;
        }
        if encap_proto == 41 {
            let mut eth = [0_u8; 14];
            if bpf_skb_load_bytes(skb, 0, eth.as_mut_ptr(), 14).cast_signed()
                < 0
            {
                return 2;
            }
            store16(eth.as_mut_ptr(), 12, u64::from(0x0800_u16.to_be()));
            if bpf_skb_store_bytes(skb, 0, eth.as_ptr(), 14, 0).cast_signed()
                < 0
            {
                return 2;
            }
        }
        0
    }

    #[inline(always)]
    fn __encap_ipv6(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        encap_proto: u8,
        l2_proto: u16,
        ext_proto: u16,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let mut udp_dst: u16 = 5555;
        let mut iph_inner = [0_u8; 40];
        let ii = iph_inner.as_mut_ptr();
        let mut h_outer = [0_u8; 70];
        let h = h_outer.as_mut_ptr();
        let mut tcph = [0_u8; 20];
        if bpf_skb_load_bytes(skb, 14, ii, 40).cast_signed() < 0 {
            return 0;
        }
        if bpf_skb_load_bytes(
            skb,
            u64::from(14_u32 + 40),
            tcph.as_mut_ptr(),
            20,
        )
        .cast_signed()
            < 0
        {
            return 0;
        }
        if load16(tcph.as_ptr(), 2) != u64::from(8000_u16.to_be()) {
            return 0;
        }
        let mut olen: i32 = 40;
        let mut flags: u64 = (1 << 0) | (1 << 2);
        let l2_len = l2_len_of(l2_proto, ext_proto, &mut udp_dst);
        flags |= (i64::from(l2_len).cast_unsigned() & 0xff) << 56;
        match encap_proto {
            47 => {
                flags |= 1 << 3;
                olen += 4;
                store16(h, 42, u64::from(l2_proto.to_be()));
                store16(h, 40, 0);
            }
            17 => {
                flags |= 1 << 4;
                olen += 8;
                store16(h, 40, u64::from(20000_u16.to_be()));
                store16(h, 42, u64::from(udp_dst.to_be()));
                let tot_len = low16(
                    u64::from(low16(load16(ii, 4)).swap_bytes())
                        + 40
                        + 8
                        + i64::from(l2_len).cast_unsigned(),
                );
                store16(h, 46, 0);
                store16(h, 44, u64::from(tot_len.to_be()));
            }
            41 => {}
            _ => return 0,
        }
        if !encap_l2(skb.cast(), h, olen, l2_proto, ext_proto, &mut flags) {
            return 2;
        }
        olen += l2_len;
        if bpf_skb_adjust_room(skb, i64::from(olen).cast_unsigned(), 1, flags)
            .cast_signed()
            != 0
        {
            return 2;
        }
        for i in 0..40_isize {
            store8(h, i, load8(ii, i));
        }
        store16(
            h,
            4,
            u64::from(
                low16(
                    i64::from(olen).cast_unsigned()
                        + u64::from(low16(load16(h, 4)).swap_bytes()),
                )
                .to_be(),
            ),
        );
        store8(h, 6, u64::from(encap_proto));
        if bpf_skb_store_bytes(
            skb,
            14,
            h,
            u64::from(olen.cast_unsigned()),
            1 << 1,
        )
        .cast_signed()
            < 0
        {
            return 2;
        }
        0
    }

    #[inline(never)]
    fn encap_ipv6_ipip6(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        let skb = skb.cast::<u8>();
        let mut h_outer = [0_u8; 70];
        let h = h_outer.as_mut_ptr();
        let mut iph_inner = [0_u8; 20];
        let ii = iph_inner.as_mut_ptr();
        let mut tcph = [0_u8; 20];
        let mut eth = [0_u8; 14];
        if bpf_skb_load_bytes(skb, 14, ii, 20).cast_signed() < 0 {
            return 0;
        }
        if bpf_skb_load_bytes(
            skb,
            u64::from(low32(14 + ((load8(ii, 0) & 0xf) << 2))),
            tcph.as_mut_ptr(),
            20,
        )
        .cast_signed()
            < 0
        {
            return 0;
        }
        if load16(tcph.as_ptr(), 2) != u64::from(8000_u16.to_be()) {
            return 0;
        }
        let olen: i32 = 40;
        let flags: u64 = (1 << 0) | (1 << 2);
        if bpf_skb_adjust_room(skb, i64::from(olen).cast_unsigned(), 1, flags)
            .cast_signed()
            != 0
        {
            return 2;
        }
        store8(h, 0, (load8(h, 0) & 0x0f) | (6 << 4));
        store8(h, 7, load8(ii, 8));
        store8(h, 9, 0xfd);
        store8(h, 23, 1);
        store8(h, 25, 0xfd);
        store8(h, 39, 2);
        store16(h, 4, load16(ii, 2));
        store8(h, 6, 4);
        if bpf_skb_store_bytes(
            skb,
            14,
            h,
            u64::from(olen.cast_unsigned()),
            1 << 1,
        )
        .cast_signed()
            < 0
        {
            return 2;
        }
        if bpf_skb_load_bytes(skb, 0, eth.as_mut_ptr(), 14).cast_signed() < 0 {
            return 2;
        }
        store16(eth.as_mut_ptr(), 12, u64::from(0x86DD_u16.to_be()));
        if bpf_skb_store_bytes(skb, 0, eth.as_ptr(), 14, 0).cast_signed() < 0 {
            return 2;
        }
        0
    }

    #[inline(always)]
    fn is_proto(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        proto: u16,
    ) -> bool {
        let skb = skb.cast::<u8>();
        load32(skb, 16) == u64::from(proto.to_be())
    }

    #[inline(never)]
    fn __encap_ipip_none(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x0800) {
            i64::from(__encap_ipv4(skb.cast(), 4, 0x0800, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_gre_none(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x0800) {
            i64::from(__encap_ipv4(skb.cast(), 47, 0x0800, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_gre_mpls(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x0800) {
            i64::from(__encap_ipv4(skb.cast(), 47, 0x8847, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_gre_eth(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x0800) {
            i64::from(__encap_ipv4(skb.cast(), 47, 0x6558, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_udp_none(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x0800) {
            i64::from(__encap_ipv4(skb.cast(), 17, 0x0800, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_udp_mpls(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x0800) {
            i64::from(__encap_ipv4(skb.cast(), 17, 0x8847, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_udp_eth(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x0800) {
            i64::from(__encap_ipv4(skb.cast(), 17, 0x6558, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_vxlan_eth(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x0800) {
            i64::from(__encap_ipv4(skb.cast(), 17, 0x6558, 0x1)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_sit_none(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x86DD) {
            i64::from(__encap_ipv4(skb.cast(), 41, 0x0800, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_ip6tnl_none(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x86DD) {
            i64::from(__encap_ipv6(skb.cast(), 41, 0x86DD, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_ipip6_none(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x0800) {
            i64::from(encap_ipv6_ipip6(skb.cast())).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_ip6gre_none(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x86DD) {
            i64::from(__encap_ipv6(skb.cast(), 47, 0x86DD, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_ip6gre_mpls(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x86DD) {
            i64::from(__encap_ipv6(skb.cast(), 47, 0x8847, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_ip6gre_eth(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x86DD) {
            i64::from(__encap_ipv6(skb.cast(), 47, 0x6558, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_ip6udp_none(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x86DD) {
            i64::from(__encap_ipv6(skb.cast(), 17, 0x86DD, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_ip6udp_mpls(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x86DD) {
            i64::from(__encap_ipv6(skb.cast(), 17, 0x8847, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_ip6udp_eth(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x86DD) {
            i64::from(__encap_ipv6(skb.cast(), 17, 0x6558, 0)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn __encap_ip6vxlan_eth(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        if is_proto(skb.cast(), 0x86DD) {
            i64::from(__encap_ipv6(skb.cast(), 17, 0x6558, 0x1)).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(always)]
    fn probe<T>(pointer: *const T, off: usize, size: u32) -> u64 {
        let mut word = 0_u64;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut word).cast(),
            u64::from(size),
            field_of(pointer, off),
        );
        word
    }

    const DECAP_L4_GRE_EXISTS: u64 = 1;
    const DECAP_L4_UDP_EXISTS: u64 = 1;
    const DECAP_IPXIP4_EXISTS: u64 = 1;
    const DECAP_IPXIP6_EXISTS: u64 = 1;

    /// `!bpf_core_enum_value_exists(enum bpf_adj_room_flags, ...)`: the
    /// immediate the loader writes for the enumerator, 1 where the kernel BTF
    /// holds it, tested against zero.
    #[inline(always)]
    fn enum_value_missing(relocated: u64) -> bool {
        relocated == 0
    }

    #[inline(never)]
    fn decap_internal(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        off: i32,
        len: i32,
        proto: i8,
        ipxip_flag: u64,
        shinfo_id: u32,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let mut flags: u64 = 1 << 0;
        let mut olen = len;
        let at = (off + len).cast_unsigned();
        match proto {
            4 => flags |= (1 << 7) | ipxip_flag,
            41 => flags |= (1 << 8) | ipxip_flag,
            60 => {
                let mut ip6_opt_hdr = [0_u8; 2];
                if bpf_skb_load_bytes(
                    skb,
                    u64::from(at),
                    ip6_opt_hdr.as_mut_ptr(),
                    2,
                )
                .cast_signed()
                    < 0
                {
                    return 0;
                }
                match ip6_opt_hdr[0] {
                    4 => flags |= (1 << 7) | ipxip_flag,
                    41 => flags |= (1 << 8) | ipxip_flag,
                    _ => return 0,
                }
            }
            47 => {
                let mut greh = [0_u8; 4];
                olen += 4;
                if enum_value_missing(DECAP_L4_GRE_EXISTS) {
                    return 2;
                }
                flags |= 1 << 9;
                if bpf_skb_load_bytes(skb, u64::from(at), greh.as_mut_ptr(), 4)
                    .cast_signed()
                    < 0
                {
                    return 0;
                }
                match low16(load16(greh.as_ptr(), 2)).swap_bytes() {
                    0x8847 => olen += 4,
                    0x6558 => olen += 14,
                    _ => {}
                }
            }
            17 => {
                let mut udph = [0_u8; 8];
                olen += 8;
                if enum_value_missing(DECAP_L4_UDP_EXISTS) {
                    return 2;
                }
                flags |= 1 << 10;
                if bpf_skb_load_bytes(skb, u64::from(at), udph.as_mut_ptr(), 8)
                    .cast_signed()
                    < 0
                {
                    return 0;
                }
                match low16(load16(udph.as_ptr(), 2)).swap_bytes() {
                    6635 => olen += 4,
                    7777 => olen += 14,
                    8472 => olen += 14 + 8,
                    _ => {}
                }
            }
            _ => return 0,
        }
        if bpf_skb_adjust_room(
            skb,
            i64::from(olen.wrapping_neg()).cast_unsigned(),
            1,
            flags,
        )
        .cast_signed()
            != 0
        {
            return 2;
        }
        let kskb: *const kernel::SkBuff = bpf_cast_to_kern_ctx(skb).cast();
        let end = probe(kskb, field!(SkBuff, end), 4);
        let shinfo = bpf_rdonly_cast(
            ptr::with_exposed_provenance::<u8>(offset(
                probe(kskb, field!(SkBuff, head), 8).wrapping_add(end),
            )),
            u64::from(shinfo_id),
        );
        let gso_size = probe(
            shinfo.cast::<kernel::SkbSharedInfo>(),
            field!(SkbSharedInfo, gso_size),
            2,
        );
        let gso_type = probe(
            shinfo.cast::<kernel::SkbSharedInfo>(),
            field!(SkbSharedInfo, gso_type),
            4,
        );
        let encapsulation =
            (probe(kskb, field!(SkBuff, encapsulation), 1) >> 6) & 1 != 0;
        let tunnel_mask: u64 = (1 << 10)
            | (1 << 11)
            | (1 << 6)
            | (1 << 7)
            | (1 << 8)
            | (1 << 9)
            | (1 << 15);
        let decap_mask: u64 = (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12);
        if gso_size != 0 {
            if flags & (1 << 10) != 0 && gso_type & ((1 << 10) | (1 << 11)) != 0
            {
                return 2;
            }
            if flags & (1 << 9) != 0 && gso_type & ((1 << 6) | (1 << 7)) != 0 {
                return 2;
            }
            if flags & (1 << 11) != 0 && gso_type & (1 << 8) != 0 {
                return 2;
            }
            if flags & (1 << 12) != 0 && gso_type & (1 << 9) != 0 {
                return 2;
            }
            if flags & decap_mask != 0 {
                if gso_type & tunnel_mask != 0 && !encapsulation {
                    return 2;
                }
                if gso_type & tunnel_mask == 0 && encapsulation {
                    return 2;
                }
            }
        } else if flags & decap_mask != 0 && encapsulation {
            return 2;
        }
        0
    }

    #[inline(never)]
    fn decap_ipv4(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        shinfo_id: u32,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let mut iph_outer = [0_u8; 20];
        if enum_value_missing(DECAP_IPXIP4_EXISTS) {
            return 2;
        }
        if bpf_skb_load_bytes(skb, 14, iph_outer.as_mut_ptr(), 20).cast_signed()
            < 0
        {
            return 0;
        }
        if iph_outer[0] & 0xf != 5 {
            return 0;
        }
        decap_internal(
            skb.cast(),
            14,
            20,
            iph_outer[9].cast_signed(),
            1 << 11,
            shinfo_id,
        )
    }

    #[inline(never)]
    fn decap_ipv6(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        shinfo_id: u32,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let mut iph_outer = [0_u8; 40];
        if enum_value_missing(DECAP_IPXIP6_EXISTS) {
            return 2;
        }
        if bpf_skb_load_bytes(skb, 14, iph_outer.as_mut_ptr(), 40).cast_signed()
            < 0
        {
            return 0;
        }
        decap_internal(
            skb.cast(),
            14,
            40,
            iph_outer[6].cast_signed(),
            1 << 12,
            shinfo_id,
        )
    }

    #[inline(never)]
    fn decap_f(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        shinfo_id: u32,
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let r0 = if load32(skb, 16) == u64::from(0x0800_u16.to_be()) {
            decap_ipv4(skb.cast(), shinfo_id)
        } else if load32(skb, 16) == u64::from(0x86DD_u16.to_be()) {
            decap_ipv6(skb.cast(), shinfo_id)
        } else {
            0
        };
        i64::from(r0).cast_unsigned()
    }

    pending!(
        __encap_ipip_none,
        __encap_gre_none,
        __encap_gre_mpls,
        __encap_gre_eth,
        __encap_udp_none,
        __encap_udp_mpls,
        __encap_udp_eth,
        __encap_vxlan_eth,
        __encap_sit_none,
        __encap_ip6tnl_none,
        __encap_ipip6_none,
        __encap_ip6gre_none,
        __encap_ip6gre_mpls,
        __encap_ip6gre_eth,
        __encap_ip6udp_none,
        __encap_ip6udp_mpls,
        __encap_ip6udp_eth,
        __encap_ip6vxlan_eth,
        decap_f,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_tunnel_kern.c:57` to `:981`, the thirty-one programs
/// `gre_set_tunnel`, `gre_set_tunnel_no_key`, `gre_get_tunnel`,
/// `ip6gretap_set_tunnel`, `ip6gretap_get_tunnel`, `erspan_set_tunnel`,
/// `erspan_get_tunnel`, `ip4ip6erspan_set_tunnel`,
/// `ip4ip6erspan_get_tunnel`, `vxlan_set_tunnel_dst`,
/// `vxlan_set_tunnel_src`, `vxlan_get_tunnel_src`, `veth_set_outer_dst`,
/// `ip6vxlan_set_tunnel_dst`, `ip6vxlan_set_tunnel_src`,
/// `ip6vxlan_get_tunnel_src`, `geneve_set_tunnel`, `geneve_get_tunnel`,
/// `ip6geneve_set_tunnel`, `ip6geneve_get_tunnel`, `ipip_set_tunnel`,
/// `ipip_get_tunnel`, `ipip_gue_set_tunnel`, `ipip_fou_set_tunnel`,
/// `ipip_encap_get_tunnel`, `ipip6_set_tunnel`, `ipip6_get_tunnel`,
/// `ip6ip6_set_tunnel`, `ip6ip6_get_tunnel`, `xfrm_get_state` and
/// `xfrm_get_state_xdp`, over the array `local_ip_map` (one `__u32`) and the
/// `.bss` globals `xfrm_reqid`, `xfrm_spi`, `xfrm_remote_ip` and
/// `xfrm_replay_window`: the `tc` programs fill the 44-byte `struct
/// bpf_tunnel_key` (`tunnel_id` 0, `remote_ipv4` and `remote_ipv6` 4,
/// `tunnel_tos` 20, `tunnel_ttl` 21, `tunnel_flags` 22, `tunnel_label` 24,
/// `local_ipv4` and `local_ipv6` 28) and hand it to
/// `bpf_skb_set_tunnel_key` with `BPF_F_TUNINFO_IPV6` (1),
/// `BPF_F_ZERO_CSUM_TX` (2), `BPF_F_SEQ_NUMBER` (8) and
/// `BPF_F_NO_TUNNEL_KEY` (16) as the source spells them, set the 12-byte
/// `struct erspan_metadata` (`version` 2, the `md2` bit fields `dir`
/// (byte 11, bit 3), `hwid` (byte 11, bits 4 to 7) and `hwid_upper` (byte
/// 10, bits 0 and 1) through `BPF_CORE_WRITE_BITFIELD`), the 4-byte `struct
/// vxlan_metadata` (`gbp` 0x800FF) or the 8-byte `struct local_geneve_opt`
/// (`opt_class` `bpf_htons(0x102)`, `type` 8, `length` 2, the data
/// `bpf_htonl(0xdeadbeef)` or `bpf_htonl(0xfeedbeef)`) through
/// `bpf_skb_set_tunnel_opt`, and the `struct bpf_fou_encap` (`dport`
/// `bpf_htons(5555)`) through `bpf_skb_set_fou_encap` with `GUE` (the
/// relocated `bpf_core_enum_value`, 1) or `FOU` (0); the `get` programs read
/// the key, the options and the encapsulation back through
/// `bpf_skb_get_tunnel_key` (`BPF_F_TUNINFO_FLAGS` 16 among the flags),
/// `bpf_skb_get_tunnel_opt` and `bpf_skb_get_fou_encap` and print them
/// through `bpf_printk` (`bpf_trace_printk`, or `bpf_trace_vprintk` past
/// three arguments), returning `TC_ACT_SHOT` (2) after `log_err` where a
/// helper fails or a value differs and `TC_ACT_OK` (0) otherwise;
/// `veth_set_outer_dst` rewrites the IPv4 destination of a VXLAN datagram
/// (UDP `dest` 4789) to `bpf_htonl(ASSIGNED_ADDR_VETH1)` through
/// `bpf_csum_diff`, `bpf_skb_store_bytes` at 30 and `bpf_l3_csum_replace` at
/// 24 and calls `bpf_skb_change_type(skb, PACKET_HOST)`; the `ipip` programs
/// check the 20-byte IPv4 header (or the 40-byte IPv6 header) within
/// `data_end` and pick the remote address for `IPPROTO_ICMP` (58 for
/// IPv6); `xfrm_get_state` copies `reqid`, `spi` and `remote_ipv4` of
/// `bpf_skb_get_xfrm_state` into the globals; the `xdp` program
/// `xfrm_get_state_xdp` slices the IPv4 and ESP headers of the xdp dynptr,
/// looks the state up through `bpf_xdp_get_xfrm_state` with the 36-byte
/// `struct bpf_xfrm_state_opts`, stores `x->replay_esn->replay_window`
/// (480, then 20) where `replay_esn` holds non-null, releases the state and
/// returns `XDP_PASS` (2). `prog_tests/test_tunnel.c` states
/// `ASSERT_OK_PTR(skel, "test_tunnel_kern__open_and_load")` on each
/// subtest: the kernel loads the thirty-one programs.
const _: () = {
    static LOCAL_IP_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(always)]
    fn printk(fmt: &[u8]) {
        bpf_trace_printk(
            fmt.as_ptr(),
            u64::from(u32::try_from(fmt.len()).unwrap_or(0)),
        );
    }

    #[inline(always)]
    fn vprintk(fmt: &[u8], args: &[u64]) {
        bpf_trace_vprintk(
            fmt.as_ptr(),
            u64::from(u32::try_from(fmt.len()).unwrap_or(0)),
            args.as_ptr(),
            u64::from(u32::try_from(args.len() * 8).unwrap_or(0)),
        );
    }

    #[inline(always)]
    fn log_err() {
        printk(b"ERROR line:%d ret:%d\n\0");
    }

    #[inline(always)]
    fn set_key(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        key: *const u8,
        flags: u64,
    ) -> u64 {
        let skb = skb.cast::<u8>();
        let ret =
            low32(bpf_skb_set_tunnel_key(skb, key, 44, flags)).cast_signed();
        if ret < 0 {
            log_err();
            return 2;
        }
        0
    }

    #[inline(always)]
    fn get_key(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        key: *mut u8,
        flags: u64,
    ) -> bool {
        let skb = skb.cast::<u8>();
        let ret =
            low32(bpf_skb_get_tunnel_key(skb, key, 44, flags)).cast_signed();
        if ret < 0 {
            log_err();
            return false;
        }
        true
    }

    #[inline(never)]
    fn gre_set_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        store32(k, 4, 0xac100164);
        store32(k, 0, 2);
        store8(k, 20, 0);
        store8(k, 21, 64);
        set_key(ptr::from_ref(context), k, 2 | 8)
    }

    #[inline(never)]
    fn gre_set_tunnel_no_key(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        store32(k, 4, 0xac100164);
        store8(k, 21, 64);
        set_key(ptr::from_ref(context), k, 2 | 8 | 16)
    }

    #[inline(never)]
    fn gre_get_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut key = [0_u8; 44];
        if !get_key(ptr::from_ref(context), key.as_mut_ptr(), 0) {
            return 2;
        }
        printk(b"key %d remote ip 0x%x\n\0");
        0
    }

    #[inline(never)]
    fn ip6gretap_set_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        store32(k, 16, u64::from(0x11_u32.to_be()));
        store32(k, 0, 2);
        store8(k, 20, 0);
        store8(k, 21, 64);
        store32(k, 24, 0xabcde);
        set_key(ptr::from_ref(context), k, 1 | 2 | 8)
    }

    #[inline(never)]
    fn ip6gretap_get_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut key = [0_u8; 44];
        if !get_key(ptr::from_ref(context), key.as_mut_ptr(), 1) {
            return 2;
        }
        printk(b"key %d remote ip6 ::%x label %x\n\0");
        0
    }

    #[inline(always)]
    fn erspan_md2(md: *mut u8, direction: u8, hwid: u8) {
        store32(md, 0, 2);
        store8(
            md,
            11,
            (load8(md, 11) & !(1 << 3)) | ((u64::from(direction) & 1) << 3),
        );
        store8(
            md,
            11,
            (load8(md, 11) & 0x0f) | ((u64::from(hwid & 0xf) & 0xf) << 4),
        );
        store8(
            md,
            10,
            (load8(md, 10) & !3) | (u64::from((hwid >> 4) & 0x3) & 3),
        );
    }

    #[inline(never)]
    fn erspan_set_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        let mut md = [0_u8; 12];
        store32(k, 4, 0xac100164);
        store32(k, 0, 2);
        store8(k, 20, 0);
        store8(k, 21, 64);
        if set_key(skb.cast(), k, 2) != 0 {
            return 2;
        }
        erspan_md2(md.as_mut_ptr(), 1, 7);
        if low32(bpf_skb_set_tunnel_opt(skb, md.as_ptr(), 12)).cast_signed() < 0
        {
            log_err();
            return 2;
        }
        0
    }

    #[inline(never)]
    fn erspan_get_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let mut md = [0_u8; 12];
        if !get_key(skb.cast(), key.as_mut_ptr(), 0) {
            return 2;
        }
        if low32(bpf_skb_get_tunnel_opt(skb, md.as_mut_ptr(), 12)).cast_signed()
            < 0
        {
            log_err();
            return 2;
        }
        printk(b"key %d remote ip 0x%x erspan version %d\n\0");
        printk(b"\tdirection %d hwid %x timestamp %u\n\0");
        0
    }

    #[inline(never)]
    fn ip4ip6erspan_set_tunnel(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        let mut md = [0_u8; 12];
        store32(k, 16, u64::from(0x11_u32.to_be()));
        store32(k, 0, 2);
        store8(k, 20, 0);
        store8(k, 21, 64);
        if set_key(skb.cast(), k, 1) != 0 {
            return 2;
        }
        erspan_md2(md.as_mut_ptr(), 0, 17);
        if low32(bpf_skb_set_tunnel_opt(skb, md.as_ptr(), 12)).cast_signed() < 0
        {
            log_err();
            return 2;
        }
        0
    }

    #[inline(never)]
    fn ip4ip6erspan_get_tunnel(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let mut md = [0_u8; 12];
        if !get_key(skb.cast(), key.as_mut_ptr(), 1) {
            return 2;
        }
        if low32(bpf_skb_get_tunnel_opt(skb, md.as_mut_ptr(), 12)).cast_signed()
            < 0
        {
            log_err();
            return 2;
        }
        printk(b"ip6erspan get key %d remote ip6 ::%x erspan version %d\n\0");
        printk(b"\tdirection %d hwid %x timestamp %u\n\0");
        0
    }

    #[inline(always)]
    fn set_vxlan_opt(skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = skb.cast::<u8>();
        let mut md = [0_u8; 4];
        store32(md.as_mut_ptr(), 0, 0x800FF);
        if low32(bpf_skb_set_tunnel_opt(skb, md.as_ptr(), 4)).cast_signed() < 0
        {
            log_err();
            return 2;
        }
        0
    }

    #[inline(never)]
    fn vxlan_set_tunnel_dst(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let local_ip_map = &raw const LOCAL_IP_MAP;
        let skb = ptr::from_ref(context).cast::<u8>();
        let index = 0_u32;
        let local_ip =
            bpf_map_lookup_elem(local_ip_map, ptr::from_ref(&index).cast());
        if local_ip.is_null() {
            log_err();
            return 2;
        }
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        store32(k, 28, 0xac100164);
        store32(k, 4, load32(local_ip, 0));
        store32(k, 0, 2);
        store8(k, 20, 0);
        store8(k, 21, 64);
        if set_key(skb.cast(), k, 2) != 0 {
            return 2;
        }
        set_vxlan_opt(skb.cast())
    }

    #[inline(never)]
    fn vxlan_set_tunnel_src(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let local_ip_map = &raw const LOCAL_IP_MAP;
        let skb = ptr::from_ref(context).cast::<u8>();
        let index = 0_u32;
        let local_ip =
            bpf_map_lookup_elem(local_ip_map, ptr::from_ref(&index).cast());
        if local_ip.is_null() {
            log_err();
            return 2;
        }
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        store32(k, 28, load32(local_ip, 0));
        store32(k, 4, 0xac100164);
        store32(k, 0, 2);
        store8(k, 20, 0);
        store8(k, 21, 64);
        if set_key(skb.cast(), k, 2) != 0 {
            return 2;
        }
        set_vxlan_opt(skb.cast())
    }

    #[inline(never)]
    fn vxlan_get_tunnel_src(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        let mut md = [0_u8; 4];
        if !get_key(skb.cast(), k, 16) {
            return 2;
        }
        if low32(bpf_skb_get_tunnel_opt(skb, md.as_mut_ptr(), 4)).cast_signed()
            < 0
        {
            log_err();
            return 2;
        }
        let flags = load16(k, 22);
        if load32(k, 28) != 0xac1001c8
            || load32(md.as_ptr(), 0) != 0x800FF
            || flags & u64::from(0x04_u16.to_be()) == 0
            || flags & u64::from(0x01_u16.to_be()) != 0
        {
            vprintk(
                b"vxlan key %d local ip 0x%x remote ip 0x%x gbp 0x%x flags 0x%x\n\0",
                &[
                    load32(k, 0),
                    load32(k, 28),
                    load32(k, 4),
                    load32(md.as_ptr(), 0),
                    u64::from(low16(flags).swap_bytes()),
                ],
            );
            log_err();
            return 2;
        }
        0
    }

    #[inline(never)]
    fn veth_set_outer_dst(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let eth = range.start;
        let assigned_ip = 0xac1001c8_u32.to_be();
        let data_end = range.end;
        if eth.wrapping_add(14) > data_end {
            log_err();
            return 2;
        }
        if load16(eth, 12) != u64::from(0x0800_u16.to_be()) {
            return 0;
        }
        let iph = eth.wrapping_add(14);
        if iph.wrapping_add(20) > data_end {
            log_err();
            return 2;
        }
        if load8(iph, 9) != 17 {
            return 0;
        }
        let udph = iph.wrapping_add(20);
        if udph.wrapping_add(8) > data_end {
            log_err();
            return 2;
        }
        if load16(udph, 2) != u64::from(4789_u16.to_be()) {
            return 0;
        }
        if load32(iph, 16) != u64::from(assigned_ip) {
            let csum = bpf_csum_diff(
                iph.wrapping_add(16),
                4,
                ptr::from_ref(&assigned_ip).cast(),
                4,
                0,
            )
            .cast_signed();
            if bpf_skb_store_bytes(
                skb,
                u64::from(14_u32 + 16),
                ptr::from_ref(&assigned_ip).cast(),
                4,
                0,
            )
            .cast_signed()
                < 0
            {
                log_err();
                return 2;
            }
            if bpf_l3_csum_replace(
                skb,
                u64::from(14_u32 + 10),
                0,
                csum.cast_unsigned(),
                0,
            )
            .cast_signed()
                < 0
            {
                log_err();
                return 2;
            }
            bpf_skb_change_type(skb, 0);
        }
        0
    }

    #[inline(never)]
    fn ip6vxlan_set_tunnel_dst(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let local_ip_map = &raw const LOCAL_IP_MAP;
        let skb = ptr::from_ref(context).cast::<u8>();
        let index = 0_u32;
        let local_ip =
            bpf_map_lookup_elem(local_ip_map, ptr::from_ref(&index).cast());
        if local_ip.is_null() {
            log_err();
            return 2;
        }
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        store32(k, 40, u64::from(0x11_u32.to_be()));
        store32(k, 16, u64::from(low32(load32(local_ip, 0)).to_be()));
        store32(k, 0, 22);
        store8(k, 20, 0);
        store8(k, 21, 64);
        set_key(skb.cast(), k, 1)
    }

    #[inline(never)]
    fn ip6vxlan_set_tunnel_src(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let local_ip_map = &raw const LOCAL_IP_MAP;
        let skb = ptr::from_ref(context).cast::<u8>();
        let index = 0_u32;
        let local_ip =
            bpf_map_lookup_elem(local_ip_map, ptr::from_ref(&index).cast());
        if local_ip.is_null() {
            log_err();
            return 2;
        }
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        store32(k, 40, u64::from(low32(load32(local_ip, 0)).to_be()));
        store32(k, 16, u64::from(0x11_u32.to_be()));
        store32(k, 0, 22);
        store8(k, 20, 0);
        store8(k, 21, 64);
        set_key(skb.cast(), k, 1)
    }

    #[inline(never)]
    fn ip6vxlan_get_tunnel_src(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let local_ip_map = &raw const LOCAL_IP_MAP;
        let skb = ptr::from_ref(context).cast::<u8>();
        let index = 0_u32;
        let local_ip =
            bpf_map_lookup_elem(local_ip_map, ptr::from_ref(&index).cast());
        if local_ip.is_null() {
            log_err();
            return 2;
        }
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        if !get_key(skb.cast(), k, 1 | 16) {
            return 2;
        }
        let flags = load16(k, 22);
        if u64::from(low32(load32(k, 40)).swap_bytes()) != load32(local_ip, 0)
            || flags & u64::from(0x04_u16.to_be()) == 0
            || flags & u64::from(0x01_u16.to_be()) == 0
        {
            vprintk(
                b"ip6vxlan key %d local ip6 ::%x remote ip6 ::%x label 0x%x flags 0x%x\n\0",
                &[
                    load32(k, 0),
                    u64::from(low32(load32(k, 40)).swap_bytes()),
                    u64::from(low32(load32(k, 16)).swap_bytes()),
                    load32(k, 24),
                    u64::from(low16(flags).swap_bytes()),
                ],
            );
            printk(b"local_ip 0x%x\n\0");
            log_err();
            return 2;
        }
        0
    }

    #[inline(always)]
    fn fill_geneve_opt(gopt: *mut u8, data: u32) {
        for i in 0..8_isize {
            store8(gopt, i, 0);
        }
        store16(gopt, 0, u64::from(0x102_u16.to_be()));
        store8(gopt, 2, 0x08);
        store8(gopt, 3, load8(gopt, 3) & !(1 << 7));
        store8(gopt, 3, load8(gopt, 3) & !(1 << 6));
        store8(gopt, 3, load8(gopt, 3) & !(1 << 5));
        store8(gopt, 3, (load8(gopt, 3) & !0x1f) | 2);
        store32(gopt, 4, u64::from(data.to_be()));
    }

    #[inline(never)]
    fn geneve_set_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        let mut local_gopt = [0_u8; 8];
        let gopt = local_gopt.as_mut_ptr();
        store32(k, 4, 0xac100164);
        store32(k, 0, 2);
        store8(k, 20, 0);
        store8(k, 21, 64);
        fill_geneve_opt(gopt, 0xdeadbeef);
        if set_key(skb.cast(), k, 2) != 0 {
            return 2;
        }
        if low32(bpf_skb_set_tunnel_opt(skb, gopt, 8)).cast_signed() < 0 {
            log_err();
            return 2;
        }
        0
    }

    #[inline(never)]
    fn geneve_get_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let mut gopt = [0_u8; 4];
        if !get_key(skb.cast(), key.as_mut_ptr(), 0) {
            return 2;
        }
        let ret = low32(bpf_skb_get_tunnel_opt(skb, gopt.as_mut_ptr(), 4))
            .cast_signed();
        if ret < 0 {
            store16(gopt.as_mut_ptr(), 0, 0);
        }
        printk(b"key %d remote ip 0x%x geneve class 0x%x\n\0");
        0
    }

    #[inline(never)]
    fn ip6geneve_set_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        let mut local_gopt = [0_u8; 8];
        let gopt = local_gopt.as_mut_ptr();
        store32(k, 16, u64::from(0x11_u32.to_be()));
        store32(k, 0, 22);
        store8(k, 20, 0);
        store8(k, 21, 64);
        if set_key(skb.cast(), k, 1) != 0 {
            return 2;
        }
        fill_geneve_opt(gopt, 0xfeedbeef);
        if low32(bpf_skb_set_tunnel_opt(skb, gopt, 8)).cast_signed() < 0 {
            log_err();
            return 2;
        }
        0
    }

    #[inline(never)]
    fn ip6geneve_get_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let mut gopt = [0_u8; 4];
        if !get_key(skb.cast(), key.as_mut_ptr(), 1) {
            return 2;
        }
        let ret = low32(bpf_skb_get_tunnel_opt(skb, gopt.as_mut_ptr(), 4))
            .cast_signed();
        if ret < 0 {
            store16(gopt.as_mut_ptr(), 0, 0);
        }
        printk(b"key %d remote ip 0x%x geneve class 0x%x\n\0");
        0
    }

    #[inline(never)]
    fn ipip_set_tunnel(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        let range = packet.as_ptr_range();
        let data = range.start;
        let iph = data;
        if data.wrapping_add(20) > range.end {
            log_err();
            return 2;
        }
        store8(k, 21, 64);
        if load8(iph, 9) == 1 {
            store32(k, 4, 0xac100164);
        }
        set_key(skb.cast(), k, 0)
    }

    #[inline(never)]
    fn ipip_get_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut key = [0_u8; 44];
        if !get_key(ptr::from_ref(context), key.as_mut_ptr(), 0) {
            return 2;
        }
        printk(b"remote ip 0x%x\n\0");
        0
    }

    #[inline(always)]
    fn ipip_encap_set_tunnel(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        r#type: i32,
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        let mut encap = [0_u8; 4];
        let e = encap.as_mut_ptr();
        let range = packet.as_ptr_range();
        let data = range.start;
        let iph = data;
        if data.wrapping_add(20) > range.end {
            log_err();
            return 2;
        }
        store8(k, 21, 64);
        if load8(iph, 9) == 1 {
            store32(k, 4, 0xac100164);
        }
        if set_key(skb.cast(), k, 0) != 0 {
            return 2;
        }
        store16(e, 0, 0);
        store16(e, 2, u64::from(5555_u16.to_be()));
        if low32(bpf_skb_set_fou_encap(
            skb,
            e,
            i64::from(r#type).cast_unsigned(),
        ))
        .cast_signed()
            < 0
        {
            log_err();
            return 2;
        }
        0
    }

    #[inline(never)]
    fn ipip_gue_set_tunnel(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        ipip_encap_set_tunnel(context, packet, 1)
    }

    #[inline(never)]
    fn ipip_fou_set_tunnel(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        ipip_encap_set_tunnel(context, packet, 0)
    }

    #[inline(never)]
    fn ipip_encap_get_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        let mut encap = [0_u8; 4];
        let e = encap.as_mut_ptr();
        if !get_key(skb.cast(), k, 0) {
            return 2;
        }
        let ret = low32(bpf_skb_get_fou_encap(skb, e)).cast_signed();
        if ret < 0 {
            log_err();
            return 2;
        }
        if low16(load16(e, 2)).swap_bytes() != 5555 {
            return 2;
        }
        vprintk(
            b"%d remote ip 0x%x, sport %d, dport %d\n\0",
            &[
                i64::from(ret).cast_unsigned(),
                load32(k, 4),
                u64::from(low16(load16(e, 0)).swap_bytes()),
                u64::from(low16(load16(e, 2)).swap_bytes()),
            ],
        );
        0
    }

    #[inline(never)]
    fn ipip6_set_tunnel(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        let range = packet.as_ptr_range();
        let data = range.start;
        let iph = data;
        if data.wrapping_add(20) > range.end {
            log_err();
            return 2;
        }
        for i in 0..44_isize {
            store8(k, i, 0);
        }
        store8(k, 21, 64);
        if load8(iph, 9) == 1 {
            store32(k, 16, u64::from(0x11_u32.to_be()));
        }
        set_key(skb.cast(), k, 1)
    }

    #[inline(never)]
    fn ipip6_get_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut key = [0_u8; 44];
        if !get_key(ptr::from_ref(context), key.as_mut_ptr(), 1) {
            return 2;
        }
        printk(b"remote ip6 %x::%x\n\0");
        0
    }

    #[inline(never)]
    fn ip6ip6_set_tunnel(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut key = [0_u8; 44];
        let k = key.as_mut_ptr();
        let range = packet.as_ptr_range();
        let data = range.start;
        let iph = data;
        if data.wrapping_add(40) > range.end {
            log_err();
            return 2;
        }
        store8(k, 21, 64);
        if load8(iph, 6) == 58 {
            store32(k, 16, u64::from(0x11_u32.to_be()));
        }
        set_key(skb.cast(), k, 1)
    }

    #[inline(never)]
    fn ip6ip6_get_tunnel(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut key = [0_u8; 44];
        if !get_key(ptr::from_ref(context), key.as_mut_ptr(), 1) {
            return 2;
        }
        printk(b"remote ip6 %x::%x\n\0");
        0
    }

    #[inline(never)]
    fn xfrm_get_state(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        xfrm_reqid: &mut i32,
        xfrm_spi: &mut i32,
        xfrm_remote_ip: &mut i32,
    ) -> u64 {
        let mut x = [0_u8; 28];
        let xp = x.as_mut_ptr();
        let ret = low32(
            bpf_skb_get_xfrm_state(
                ptr::from_ref(context).cast::<u8>(),
                0,
                xp,
                28,
                0,
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        if ret < 0 {
            return 0;
        }
        *xfrm_reqid = low32(load32(xp, 0)).cast_signed();
        *xfrm_spi = low32(load32(xp, 4)).swap_bytes().cast_signed();
        *xfrm_remote_ip = low32(load32(xp, 12)).swap_bytes().cast_signed();
        0
    }

    #[inline(always)]
    fn probe<T>(pointer: *const T, off: usize, size: u32) -> u64 {
        let mut word = 0_u64;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut word).cast(),
            u64::from(size),
            field_of(pointer, off),
        );
        word
    }

    #[inline(never)]
    fn xfrm_get_state_xdp(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        xfrm_replay_window: &mut i32,
    ) -> u64 {
        let xdp = ptr::from_ref(context).cast::<u8>();
        let mut opts = [0_u8; 36];
        let o = opts.as_mut_ptr();
        let mut x: Option<Referenced<'static, kernel::XfrmState>> = None;
        let mut esph_buf = [0_u8; 8];
        let mut iph_buf = [0_u8; 20];
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        'out: {
            if low32(bpf_dynptr_from_xdp(xdp, 0, dynptr.as_mut_ptr().cast()))
                .cast_signed()
                != 0
            {
                break 'out;
            }
            let mut off: u32 = 14;
            let iph = bpf_dynptr_slice(
                dynptr.as_ptr().cast(),
                u64::from(off),
                iph_buf.as_mut_ptr(),
                20,
            );
            if iph.is_null() || load8(iph, 9) != 50 {
                break 'out;
            }
            off += 20;
            let esph = bpf_dynptr_slice(
                dynptr.as_ptr().cast(),
                u64::from(off),
                esph_buf.as_mut_ptr(),
                8,
            );
            if esph.is_null() {
                break 'out;
            }
            store32(o, 4, (-1_i32).cast_unsigned().into());
            store32(o, 12, load32(iph, 16));
            store32(o, 28, load32(esph, 0));
            store8(o, 32, 50);
            store16(o, 34, 2);
            x = bpf_xdp_get_xfrm_state(xdp, o, 36);
            let Some(state) = &x else {
                break 'out;
            };
            let replay_esn =
                probe(state.as_ptr(), field!(XfrmState, replay_esn), 8);
            if replay_esn == 0 {
                break 'out;
            }
            *xfrm_replay_window = low32(probe(
                ptr::with_exposed_provenance::<u8>(offset(replay_esn)),
                20,
                4,
            ))
            .cast_signed();
        }
        if let Some(x) = x {
            bpf_xdp_xfrm_state_release(x);
        }
        2
    }

    holds!(xfrm_get_state => [LinuxSafe, XDP]);
    holds!(
        gre_set_tunnel,
        gre_set_tunnel_no_key,
        gre_get_tunnel,
        ip6gretap_set_tunnel,
        ip6gretap_get_tunnel,
        erspan_set_tunnel,
        erspan_get_tunnel,
        ip4ip6erspan_set_tunnel,
        ip4ip6erspan_get_tunnel,
        vxlan_set_tunnel_dst,
        vxlan_set_tunnel_src,
        vxlan_get_tunnel_src,
        ip6vxlan_set_tunnel_dst,
        ip6vxlan_set_tunnel_src,
        ip6vxlan_get_tunnel_src,
        geneve_get_tunnel,
        ip6geneve_get_tunnel,
        ipip_get_tunnel,
        ipip6_get_tunnel,
        ip6ip6_get_tunnel,
        => [LinuxSafe, XDP]
    );
    pending!(
        veth_set_outer_dst,
        geneve_set_tunnel,
        ip6geneve_set_tunnel,
        ipip_set_tunnel,
        ipip_gue_set_tunnel,
        ipip_fou_set_tunnel,
        ipip_encap_get_tunnel,
        ipip6_set_tunnel,
        ip6ip6_set_tunnel,
        xfrm_get_state_xdp,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_cls_redirect.c:933`, `cls_redirect`, over the per-CPU array
/// `metrics_map` (one 216-byte `metrics_t` of twenty-seven `uint64_t`
/// counters, looked up with the `uint64_t` key 0) and the frozen `.rodata`
/// `ENCAPSULATION_PORT` and `ENCAPSULATION_IP`, the functions marked
/// `INLINING` (`__always_inline`) inlined: the `tc` program returns
/// `TC_ACT_SHOT` (2) for a null metrics value, counts the packet, returns
/// `TC_ACT_OK` (0) for `skb->protocol` other than `bpf_htons(ETH_P_IP)`, for
/// a failed `bpf_skb_pull_data(skb, sizeof(*encap))` (50) and where the
/// packed 50-byte `encap_headers_t` (`eth` 0, `ip` 14, `udp` 34, `gue` 42
/// with `hlen` bits 0 to 4, `control` bit 5, `variant` bits 6 and 7,
/// `proto_ctype` 43 and `flags` 44, `unigue` 46 with `last_hop_gre` bit 2,
/// `forward_syn` bit 3, `version` bits 4 to 7, `reserved` 47, `next_hop` 48
/// and `hop_count` 49) passes `data_end` (`buf_assign` on `buf_t`, `head`
/// and `tail` the packet pointers), for an `ihl` other than 5, another
/// destination, protocol or UDP port, and `TC_ACT_SHOT` for a fragment or a
/// GUE or UniGUE header off its form (`hlen` other than `1 + hop_count`);
/// `get_next_hop` skips and copies the next hop through `buf_skip` (`buf_off`
/// plus the length within `skb->len`) and `buf_copy` (`bpf_skb_load_bytes`
/// at `buf_off`, the distance of `head` from `skb->data`); a zero next hop
/// accepts the packet locally (`accept_locally`: the encapsulation removed
/// through `bpf_skb_adjust_room(skb, -encap_overhead, BPF_ADJ_ROOM_MAC,
/// BPF_F_ADJ_ROOM_FIXED_GSO | BPF_F_ADJ_ROOM_NO_CSUM_RESET)` and
/// `bpf_csum_level(skb, BPF_CSUM_LEVEL_DEC)`, then `bpf_redirect(skb->ifindex,
/// BPF_F_INGRESS)`). The inner packet is classified by `process_ipv4` and
/// `process_ipv6` (the headers through `buf_assign` into scratch copies, the
/// IPv6 extension headers over six unrolled steps, ICMP echo, echo reply,
/// destination unreachable and packet too big, the TCP `syn`, and the socket
/// lookups `bpf_skc_lookup_tcp` and `bpf_sk_lookup_udp` on the `struct
/// bpf_sock_tuple` `fill_tuple` writes, with `sk->state` (72) against
/// `BPF_TCP_LISTEN` (10) and `BPF_TCP_ESTABLISHED` (1),
/// `bpf_tcp_check_syncookie` and `bpf_sk_release`); an `UNKNOWN` verdict,
/// or `SYN` with `forward_syn`, forwards the packet (`forward_to_next_hop`:
/// the MAC addresses swapped, the outer addresses rewritten with
/// `bpf_l3_csum_replace` at 24, or for the last hop with `last_hop_gre`
/// `forward_with_gre`: the inner TTL or hop limit taken down through
/// `bpf_skb_load_bytes`, `bpf_l3_csum_replace` and `bpf_skb_store_bytes`,
/// `bpf_check_mtu`, `bpf_skb_adjust_room(skb, delta, BPF_ADJ_ROOM_NET, ...)`,
/// `bpf_csum_level(skb, BPF_CSUM_LEVEL_INC)`, `bpf_skb_pull_data(skb,
/// sizeof(encap_gre_t))` and the 38-byte `encap_gre_t` rewritten with
/// `pkt_ipv4_checksum`), each failure counted and answered `TC_ACT_SHOT`,
/// and every other verdict counts and accepts locally.
/// `prog_tests/cls_redirect.c` states `CHECK(err, "skel_load", "failed:
/// %d\n", err)` on `test_cls_redirect__load(skel)`: the kernel loads the
/// program.
const _: () = {
    static METRICS_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 216, 1, 0);

    struct Buf {
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        data: *const u8,
        head: *mut u8,
        tail: *const u8,
    }

    #[inline(always)]
    fn inc(metrics: *mut u8, field: isize) {
        store64(
            metrics,
            8 * field,
            load64(metrics, 8 * field).wrapping_add(1),
        );
    }

    #[inline(always)]
    fn buf_off(buf: &Buf) -> u64 {
        address(buf.head).wrapping_sub(address(buf.data))
    }

    #[inline(always)]
    fn buf_copy(buf: &mut Buf, dst: *mut u8, len: u64) -> bool {
        if bpf_skb_load_bytes(
            buf.skb.cast(),
            u64::from(low32(buf_off(buf))),
            dst,
            u64::from(low32(len)),
        )
        .cast_signed()
            != 0
        {
            return false;
        }
        buf.head = buf.head.wrapping_add(offset(len));
        true
    }

    #[inline(always)]
    fn buf_skip(buf: &mut Buf, len: u64) -> bool {
        if buf_off(buf).wrapping_add(len) > load32(buf.skb.cast(), 0) {
            return false;
        }
        buf.head = buf.head.wrapping_add(offset(len));
        true
    }

    #[inline(always)]
    fn buf_assign(buf: &mut Buf, len: u64, scratch: *mut u8) -> *mut u8 {
        if buf.head.wrapping_add(offset(len)).cast_const() > buf.tail {
            if scratch.is_null() {
                return ptr::null_mut();
            }
            return if buf_copy(buf, scratch, len) {
                scratch
            } else {
                ptr::null_mut()
            };
        }
        let ptr = buf.head;
        buf.head = buf.head.wrapping_add(offset(len));
        ptr
    }

    #[inline(always)]
    fn pkt_skip_ipv4_options(buf: &mut Buf, ipv4: *const u8) -> bool {
        if load8(ipv4, 0) & 0xf <= 5 {
            return true;
        }
        buf_skip(buf, ((load8(ipv4, 0) & 0xf) - 5) * 4)
    }

    #[inline(always)]
    fn ipv4_is_fragment(ip: *const u8) -> bool {
        let frag_off = low16(load16(ip, 6)) & 0x1FFF_u16.to_be();
        (low16(load16(ip, 6)) & 0x2000_u16.to_be()) != 0 || frag_off > 0
    }

    #[inline(always)]
    fn pkt_parse_ipv4(pkt: &mut Buf, scratch: *mut u8) -> *mut u8 {
        let ipv4 = buf_assign(pkt, 20, scratch);
        if ipv4.is_null() {
            return ptr::null_mut();
        }
        if load8(ipv4, 0) & 0xf < 5 {
            return ptr::null_mut();
        }
        if !pkt_skip_ipv4_options(pkt, ipv4) {
            return ptr::null_mut();
        }
        ipv4
    }

    #[inline(always)]
    fn pkt_parse_icmp_l4_ports(pkt: &mut Buf, ports: *mut u8) -> bool {
        if !buf_copy(pkt, ports, 4) {
            return false;
        }
        let dst = load16(ports, 0);
        store16(ports, 0, load16(ports, 2));
        store16(ports, 2, dst);
        true
    }

    #[inline(always)]
    fn pkt_checksum_fold(mut csum: u32) -> u16 {
        csum = (csum & 0xffff) + (csum >> 16);
        csum = (csum & 0xffff) + (csum >> 16);
        low16(u64::from(!csum))
    }

    #[inline(always)]
    fn pkt_ipv4_checksum(iph: *mut u8) {
        store16(iph, 10, 0);
        let mut acc: u32 = 0;
        for i in 0..10_isize {
            acc = acc.wrapping_add(low32(load16(iph, 2 * i)));
        }
        store16(iph, 10, u64::from(pkt_checksum_fold(acc)));
    }

    #[inline(always)]
    fn pkt_skip_ipv6_extension_headers(
        pkt: &mut Buf,
        ipv6: *const u8,
        upper_proto: &mut u8,
        is_fragment: &mut bool,
    ) -> bool {
        let mut exthdr = [0_u8; 2];
        let e = exthdr.as_mut_ptr();
        store8(e, 0, load8(ipv6, 6));
        *is_fragment = false;
        for _i in 0..6 {
            match load8(e, 0) {
                44 | 0 | 43 | 60 | 135 => {
                    if load8(e, 0) == 44 {
                        *is_fragment = true;
                    }
                    if !buf_copy(pkt, e, 2) {
                        return false;
                    }
                    if !buf_skip(pkt, (load8(e, 1) + 1) * 8 - 2) {
                        return false;
                    }
                }
                _ => {
                    *upper_proto = low8(load8(e, 0));
                    return true;
                }
            }
        }
        false
    }

    #[inline(always)]
    fn pkt_parse_ipv6(
        pkt: &mut Buf,
        scratch: *mut u8,
        proto: &mut u8,
        is_fragment: &mut bool,
    ) -> *mut u8 {
        let ipv6 = buf_assign(pkt, 40, scratch);
        if ipv6.is_null() {
            return ptr::null_mut();
        }
        if !pkt_skip_ipv6_extension_headers(pkt, ipv6, proto, is_fragment) {
            return ptr::null_mut();
        }
        ipv6
    }

    #[inline(always)]
    fn get_global_metrics(metrics_map: &'static BpfMap) -> *mut u8 {
        let key: u64 = 0;
        bpf_map_lookup_elem(metrics_map, ptr::from_ref(&key).cast())
    }

    #[inline(always)]
    fn accept_locally(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        encap: *mut u8,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let payload_off = 50 + 4 * low32(load8(encap, 49)).cast_signed();
        let encap_overhead = payload_off - 14;
        if load8(encap, 43) == 41 {
            store16(encap, 12, u64::from(0x86DD_u16.to_be()));
        }
        if bpf_skb_adjust_room(
            skb,
            i64::from(encap_overhead.wrapping_neg()).cast_unsigned(),
            1,
            (1 << 0) | (1 << 5),
        )
        .cast_signed()
            != 0
            || bpf_csum_level(skb, 2).cast_signed() != 0
        {
            return 2;
        }
        low32(bpf_redirect(u64::from(low32(load32(skb, 40))), 1)).cast_signed()
    }

    #[inline(always)]
    fn forward_with_gre(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        encap: *mut u8,
        next_hop: *const u8,
        metrics: *mut u8,
        encapsulation_ip: &u32,
        pulled: &mut [u8],
    ) -> i32 {
        let skb = skb.cast::<u8>();
        inc(metrics, 11);
        let payload_off = 50 + 4 * low32(load8(encap, 49)).cast_signed();
        let encap_overhead = payload_off - 14 - 20;
        let delta: i32 = 4 - encap_overhead;
        let mut proto: u16 = 0x0800;
        let mut mtu_len: u32 = 0;
        let mut ttl: u8 = 0;
        if load8(encap, 43) == 41 {
            proto = 0x86DD;
            let rc = bpf_skb_load_bytes(
                skb,
                u64::from((payload_off + 7).cast_unsigned()),
                &raw mut ttl,
                1,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
            if ttl == 0 {
                inc(metrics, 25);
                return 2;
            }
            ttl = ttl.wrapping_sub(1);
            let rc = bpf_skb_store_bytes(
                skb,
                u64::from((payload_off + 7).cast_unsigned()),
                &raw const ttl,
                1,
                0,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
        } else {
            let rc = bpf_skb_load_bytes(
                skb,
                u64::from((payload_off + 8).cast_unsigned()),
                &raw mut ttl,
                1,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
            if ttl == 0 {
                inc(metrics, 25);
                return 2;
            }
            let rc = bpf_l3_csum_replace(
                skb,
                u64::from((payload_off + 10).cast_unsigned()),
                u64::from(ttl),
                i64::from(i32::from(ttl) - 1).cast_unsigned(),
                2,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
            ttl = ttl.wrapping_sub(1);
            let rc = bpf_skb_store_bytes(
                skb,
                u64::from((payload_off + 8).cast_unsigned()),
                &raw const ttl,
                1,
                0,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
        }
        if bpf_check_mtu(
            skb,
            u64::from(low32(load32(skb, 40))),
            &raw mut mtu_len,
            i64::from(delta).cast_unsigned(),
            0,
        )
        .cast_signed()
            != 0
        {
            inc(metrics, 26);
            return 2;
        }
        if bpf_skb_adjust_room(
            skb,
            i64::from(delta).cast_unsigned(),
            0,
            (1 << 0) | (1 << 5),
        )
        .cast_signed()
            != 0
            || bpf_csum_level(skb, 1).cast_signed() != 0
        {
            inc(metrics, 23);
            return 2;
        }
        if bpf_skb_pull_data(skb, 38).cast_signed() != 0 {
            inc(metrics, 24);
            return 2;
        }
        let range = pulled.as_mut_ptr_range();
        let mut pkt = Buf {
            skb: skb.cast(),
            data: range.start,
            head: range.start,
            tail: range.end,
        };
        let encap_gre = buf_assign(&mut pkt, 38, ptr::null_mut());
        if encap_gre.is_null() {
            inc(metrics, 24);
            return 2;
        }
        store8(encap_gre, 14 + 9, 47);
        store32(encap_gre, 14 + 16, load32(next_hop, 0));
        store32(encap_gre, 14 + 12, u64::from(*encapsulation_ip));
        store16(
            encap_gre,
            14 + 2,
            u64::from(
                low16(load16(encap_gre, 14 + 2))
                    .swap_bytes()
                    .wrapping_add(low16(i64::from(delta).cast_unsigned()))
                    .to_be(),
            ),
        );
        store16(encap_gre, 34, 0);
        store16(encap_gre, 36, u64::from(proto.to_be()));
        pkt_ipv4_checksum(encap_gre.wrapping_add(14));
        low32(bpf_redirect(u64::from(low32(load32(skb, 40))), 0)).cast_signed()
    }

    #[inline(always)]
    fn forward_to_next_hop(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        encap: *mut u8,
        next_hop: *const u8,
        metrics: *mut u8,
        encapsulation_ip: &u32,
        pulled: &mut [u8],
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let mut temp = [0_u8; 6];
        let t = temp.as_mut_ptr();
        for i in 0..6_isize {
            store8(t, i, load8(encap, i));
        }
        for i in 0..6_isize {
            store8(encap, i, load8(encap, 6 + i));
        }
        for i in 0..6_isize {
            store8(encap, 6 + i, load8(t, i));
        }
        if i64::from(low32(load8(encap, 48)))
            == i64::from(low32(load8(encap, 49))) - 1
            && (load8(encap, 46) >> 2) & 1 != 0
        {
            return forward_with_gre(
                skb.cast(),
                encap,
                next_hop,
                metrics,
                encapsulation_ip,
                pulled,
            );
        }
        inc(metrics, 10);
        let old_saddr = load32(encap, 26);
        store32(encap, 26, load32(encap, 30));
        store32(encap, 30, load32(next_hop, 0));
        if load8(encap, 48) < load8(encap, 49) {
            store8(encap, 48, load8(encap, 48) + 1);
        }
        let off: u64 = 14 + 10;
        let ret = low32(
            bpf_l3_csum_replace(
                skb,
                u64::from(low32(off)),
                old_saddr,
                load32(next_hop, 0),
                4,
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        if ret < 0 {
            return 2;
        }
        low32(bpf_redirect(u64::from(low32(load32(skb, 40))), 0)).cast_signed()
    }

    #[inline(always)]
    fn skip_next_hops(pkt: &mut Buf, n: i32) -> i32 {
        match n {
            1 => {
                if !buf_skip(pkt, 4) {
                    return 2;
                }
                -1
            }
            0 => -1,
            _ => 2,
        }
    }

    #[inline(always)]
    fn get_next_hop(pkt: &mut Buf, encap: *const u8, next_hop: *mut u8) -> i32 {
        if load8(encap, 48) > load8(encap, 49) {
            return 2;
        }
        let ret = skip_next_hops(pkt, low32(load8(encap, 48)).cast_signed());
        if ret != -1 {
            return ret;
        }
        if load8(encap, 48) == load8(encap, 49) {
            store32(next_hop, 0, 0);
            return -1;
        }
        if !buf_copy(pkt, next_hop, 4) {
            return 2;
        }
        skip_next_hops(
            pkt,
            low32(load8(encap, 49)).cast_signed()
                - low32(load8(encap, 48)).cast_signed()
                - 1,
        )
    }

    #[inline(always)]
    fn fill_tuple(
        tuple: *mut u8,
        iph: *const u8,
        iphlen: u64,
        sport: u64,
        dport: u64,
    ) -> u64 {
        match iphlen {
            20 => {
                store32(tuple, 4, load32(iph, 16));
                store32(tuple, 0, load32(iph, 12));
                store16(tuple, 8, sport);
                store16(tuple, 10, dport);
                12
            }
            40 => {
                for i in 0..4_isize {
                    store32(tuple, 16 + 4 * i, load32(iph, 24 + 4 * i));
                    store32(tuple, 4 * i, load32(iph, 8 + 4 * i));
                }
                store16(tuple, 32, sport);
                store16(tuple, 34, dport);
                36
            }
            _ => 0,
        }
    }

    #[inline(always)]
    fn classify_tcp(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        tuple: *const u8,
        tuplen: u64,
        iph: *const u8,
        tcp: *const u8,
    ) -> u32 {
        let sk = bpf_skc_lookup_tcp(
            skb.cast(),
            tuple,
            u64::from(low32(tuplen)),
            u64::MAX,
            0,
        );
        if sk.is_null() {
            return 1;
        }
        if load32(sk.cast(), 72) != 10 {
            bpf_sk_release(sk);
            return 5;
        }
        if !iph.is_null() && !tcp.is_null() {
            let mut iphlen: u64 = 20;
            if tuplen == 36 {
                iphlen = 40;
            }
            if bpf_tcp_check_syncookie(
                sk,
                iph,
                u64::from(low32(iphlen)),
                tcp,
                20,
            )
            .cast_signed()
                == 0
            {
                bpf_sk_release(sk);
                return 4;
            }
        }
        bpf_sk_release(sk);
        1
    }

    #[inline(always)]
    fn classify_udp(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        tuple: *const u8,
        tuplen: u64,
    ) -> u32 {
        let sk = bpf_sk_lookup_udp(
            skb.cast(),
            tuple,
            u64::from(low32(tuplen)),
            u64::MAX,
            0,
        );
        if sk.is_null() {
            return 1;
        }
        if load32(sk.cast(), 72) == 1 {
            bpf_sk_release(sk.cast());
            return 5;
        }
        bpf_sk_release(sk.cast());
        1
    }

    #[inline(always)]
    fn classify_icmp(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        proto: u8,
        tuple: *const u8,
        tuplen: u64,
        metrics: *mut u8,
    ) -> u32 {
        match proto {
            6 => classify_tcp(skb, tuple, tuplen, ptr::null(), ptr::null()),
            17 => classify_udp(skb, tuple, tuplen),
            _ => {
                inc(metrics, 16);
                0
            }
        }
    }

    #[inline(always)]
    fn process_icmpv4(pkt: &mut Buf, metrics: *mut u8) -> u32 {
        let mut icmp = [0_u8; 8];
        if !buf_copy(pkt, icmp.as_mut_ptr(), 8) {
            inc(metrics, 16);
            return 0;
        }
        if icmp[0] == 0 {
            inc(metrics, 21);
            return 0;
        }
        if icmp[0] == 8 {
            return 2;
        }
        if icmp[0] != 3 || icmp[1] != 4 {
            inc(metrics, 17);
            return 0;
        }
        let mut ip4 = [0_u8; 20];
        let ipv4 = pkt_parse_ipv4(pkt, ip4.as_mut_ptr());
        if ipv4.is_null() {
            inc(metrics, 18);
            return 0;
        }
        let mut tuple = [0_u8; 36];
        let t = tuple.as_mut_ptr();
        store32(t, 0, load32(ipv4, 16));
        store32(t, 4, load32(ipv4, 12));
        if !pkt_parse_icmp_l4_ports(pkt, t.wrapping_add(8)) {
            inc(metrics, 18);
            return 0;
        }
        classify_icmp(pkt.skb, low8(load8(ipv4, 9)), t, 12, metrics)
    }

    #[inline(always)]
    fn process_icmpv6(pkt: &mut Buf, metrics: *mut u8) -> u32 {
        let mut icmp6 = [0_u8; 8];
        if !buf_copy(pkt, icmp6.as_mut_ptr(), 8) {
            inc(metrics, 16);
            return 0;
        }
        if icmp6[0] == 129 {
            inc(metrics, 21);
            return 0;
        }
        if icmp6[0] == 128 {
            return 2;
        }
        if icmp6[0] != 2 {
            inc(metrics, 17);
            return 0;
        }
        let mut is_fragment = false;
        let mut l4_proto: u8 = 0;
        let mut ipv6_buf = [0_u8; 40];
        let ipv6 = pkt_parse_ipv6(
            pkt,
            ipv6_buf.as_mut_ptr(),
            &mut l4_proto,
            &mut is_fragment,
        );
        if ipv6.is_null() {
            inc(metrics, 18);
            return 0;
        }
        if is_fragment {
            inc(metrics, 15);
            return 0;
        }
        let mut tuple = [0_u8; 36];
        let t = tuple.as_mut_ptr();
        for i in 0..4_isize {
            store32(t, 4 * i, load32(ipv6, 24 + 4 * i));
            store32(t, 16 + 4 * i, load32(ipv6, 8 + 4 * i));
        }
        if !pkt_parse_icmp_l4_ports(pkt, t.wrapping_add(32)) {
            inc(metrics, 18);
            return 0;
        }
        classify_icmp(pkt.skb, l4_proto, t, 36, metrics)
    }

    #[inline(always)]
    fn process_tcp(
        pkt: &mut Buf,
        iph: *const u8,
        iphlen: u64,
        metrics: *mut u8,
    ) -> u32 {
        inc(metrics, 3);
        let mut tcp_buf = [0_u8; 20];
        let tcp = buf_assign(pkt, 20, tcp_buf.as_mut_ptr());
        if tcp.is_null() {
            inc(metrics, 19);
            return 0;
        }
        if (load8(tcp, 13) >> 1) & 1 != 0 {
            return 3;
        }
        let mut tuple = [0_u8; 36];
        let tuplen = fill_tuple(
            tuple.as_mut_ptr(),
            iph,
            iphlen,
            load16(tcp, 0),
            load16(tcp, 2),
        );
        classify_tcp(pkt.skb, tuple.as_ptr(), tuplen, iph, tcp)
    }

    #[inline(always)]
    fn process_udp(
        pkt: &mut Buf,
        iph: *const u8,
        iphlen: u64,
        metrics: *mut u8,
    ) -> u32 {
        inc(metrics, 4);
        let mut udp_buf = [0_u8; 8];
        let udph = buf_assign(pkt, 8, udp_buf.as_mut_ptr());
        if udph.is_null() {
            inc(metrics, 20);
            return 0;
        }
        let mut tuple = [0_u8; 36];
        let tuplen = fill_tuple(
            tuple.as_mut_ptr(),
            iph,
            iphlen,
            load16(udph, 0),
            load16(udph, 2),
        );
        classify_udp(pkt.skb, tuple.as_ptr(), tuplen)
    }

    #[inline(always)]
    fn process_ipv4(pkt: &mut Buf, metrics: *mut u8) -> u32 {
        inc(metrics, 1);
        let mut ip4 = [0_u8; 20];
        let ipv4 = pkt_parse_ipv4(pkt, ip4.as_mut_ptr());
        if ipv4.is_null() {
            inc(metrics, 14);
            return 0;
        }
        if load8(ipv4, 0) >> 4 != 4 {
            inc(metrics, 14);
            return 0;
        }
        if ipv4_is_fragment(ipv4) {
            inc(metrics, 15);
            return 0;
        }
        match load8(ipv4, 9) {
            1 => process_icmpv4(pkt, metrics),
            6 => process_tcp(pkt, ipv4, 20, metrics),
            17 => process_udp(pkt, ipv4, 20, metrics),
            _ => {
                inc(metrics, 13);
                0
            }
        }
    }

    #[inline(always)]
    fn process_ipv6(pkt: &mut Buf, metrics: *mut u8) -> u32 {
        inc(metrics, 2);
        let mut l4_proto: u8 = 0;
        let mut is_fragment = false;
        let mut ipv6_buf = [0_u8; 40];
        let ipv6 = pkt_parse_ipv6(
            pkt,
            ipv6_buf.as_mut_ptr(),
            &mut l4_proto,
            &mut is_fragment,
        );
        if ipv6.is_null() {
            inc(metrics, 14);
            return 0;
        }
        if load8(ipv6, 0) >> 4 != 6 {
            inc(metrics, 14);
            return 0;
        }
        if is_fragment {
            inc(metrics, 15);
            return 0;
        }
        match l4_proto {
            58 => process_icmpv6(pkt, metrics),
            6 => process_tcp(pkt, ipv6, 40, metrics),
            17 => process_udp(pkt, ipv6, 40, metrics),
            _ => {
                inc(metrics, 13);
                0
            }
        }
    }

    #[inline(never)]
    fn cls_redirect(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
        pulled: &mut [u8],
        encapsulation_port: &u16,
        encapsulation_ip: &u32,
    ) -> u64 {
        let metrics_map = &METRICS_MAP;
        let skb = ptr::from_ref(context).cast::<u8>();
        let metrics = get_global_metrics(metrics_map);
        if metrics.is_null() {
            return 2;
        }
        inc(metrics, 0);
        if load32(skb, 16) != u64::from(0x0800_u16.to_be()) {
            return 0;
        }
        if bpf_skb_pull_data(skb, 50).cast_signed() != 0 {
            return 0;
        }
        let range = packet.as_mut_ptr_range();
        let mut pkt = Buf {
            skb: skb.cast(),
            data: range.start,
            head: range.start,
            tail: range.end,
        };
        let encap = buf_assign(&mut pkt, 50, ptr::null_mut());
        if encap.is_null() {
            return 0;
        }
        if load8(encap, 14) & 0xf != 5 {
            return 0;
        }
        if load32(encap, 30) != u64::from(*encapsulation_ip)
            || load8(encap, 23) != 17
        {
            return 0;
        }
        if load16(encap, 36) != u64::from(*encapsulation_port) {
            return 0;
        }
        if ipv4_is_fragment(encap.wrapping_add(14)) {
            inc(metrics, 15);
            return 2;
        }
        if (load8(encap, 42) >> 6) & 3 != 0 {
            inc(metrics, 22);
            return 2;
        }
        if (load8(encap, 42) >> 5) & 1 != 0 {
            inc(metrics, 22);
            return 2;
        }
        if load16(encap, 44) != 0 {
            inc(metrics, 22);
            return 2;
        }
        if load8(encap, 42) & 0x1f != 4 / 4 + load8(encap, 49) {
            inc(metrics, 22);
            return 2;
        }
        if (load8(encap, 46) >> 4) & 0xf != 0 {
            inc(metrics, 22);
            return 2;
        }
        if load8(encap, 47) != 0 {
            return 2;
        }
        let mut next_hop = [0_u8; 4];
        let nh = next_hop.as_mut_ptr();
        let ret = get_next_hop(&mut pkt, encap, nh);
        if ret != -1 {
            return i64::from(ret).cast_unsigned();
        }
        if load32(nh, 0) == 0 {
            inc(metrics, 7);
            return i64::from(accept_locally(skb.cast(), encap))
                .cast_unsigned();
        }
        let verdict = match load8(encap, 43) {
            4 => process_ipv4(&mut pkt, metrics),
            41 => process_ipv6(&mut pkt, metrics),
            _ => {
                inc(metrics, 12);
                return 2;
            }
        };
        match verdict {
            0 => return 2,
            1 => {
                return i64::from(forward_to_next_hop(
                    skb.cast(),
                    encap,
                    nh,
                    metrics,
                    encapsulation_ip,
                    pulled,
                ))
                .cast_unsigned();
            }
            2 => inc(metrics, 8),
            3 => {
                if (load8(encap, 46) >> 3) & 1 != 0 {
                    return i64::from(forward_to_next_hop(
                        skb.cast(),
                        encap,
                        nh,
                        metrics,
                        encapsulation_ip,
                        pulled,
                    ))
                    .cast_unsigned();
                }
                inc(metrics, 5);
            }
            4 => inc(metrics, 6),
            5 => inc(metrics, 9),
            _ => {}
        }
        i64::from(accept_locally(skb.cast(), encap)).cast_unsigned()
    }

    pending!(cls_redirect => [LinuxSafe, XDP]);
};

/// `progs/test_cls_redirect_subprogs.c:2`, `cls_redirect`, the program of
/// `progs/test_cls_redirect.c` compiled with `SUBPROGS`, so that every
/// function marked `INLINING` (`pkt_skip_ipv4_options` to `process_ipv6`,
/// twenty-two of them) stays a `__noinline` local function the kernel checks
/// as a subprogram, the `__always_inline` buffer functions inlined.
/// `prog_tests/cls_redirect.c` states `CHECK(err, "skel_load", "failed:
/// %d\n", err)` on `test_cls_redirect_subprogs__load(skel)`: the kernel loads
/// the program.
const _: () = {
    static METRICS_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 216, 1, 0);

    struct Buf {
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        data: *const u8,
        head: *mut u8,
        tail: *const u8,
    }

    #[inline(always)]
    fn inc(metrics: *mut u8, field: isize) {
        store64(
            metrics,
            8 * field,
            load64(metrics, 8 * field).wrapping_add(1),
        );
    }

    #[inline(always)]
    fn buf_off(buf: &Buf) -> u64 {
        address(buf.head).wrapping_sub(address(buf.data))
    }

    #[inline(always)]
    fn buf_copy(buf: &mut Buf, dst: *mut u8, len: u64) -> bool {
        if bpf_skb_load_bytes(
            buf.skb.cast(),
            u64::from(low32(buf_off(buf))),
            dst,
            u64::from(low32(len)),
        )
        .cast_signed()
            != 0
        {
            return false;
        }
        buf.head = buf.head.wrapping_add(offset(len));
        true
    }

    #[inline(always)]
    fn buf_skip(buf: &mut Buf, len: u64) -> bool {
        if buf_off(buf).wrapping_add(len) > load32(buf.skb.cast(), 0) {
            return false;
        }
        buf.head = buf.head.wrapping_add(offset(len));
        true
    }

    #[inline(always)]
    fn buf_assign(buf: &mut Buf, len: u64, scratch: *mut u8) -> *mut u8 {
        if buf.head.wrapping_add(offset(len)).cast_const() > buf.tail {
            if scratch.is_null() {
                return ptr::null_mut();
            }
            return if buf_copy(buf, scratch, len) {
                scratch
            } else {
                ptr::null_mut()
            };
        }
        let ptr = buf.head;
        buf.head = buf.head.wrapping_add(offset(len));
        ptr
    }

    #[inline(never)]
    fn pkt_skip_ipv4_options(buf: &mut Buf, ipv4: *const u8) -> bool {
        if load8(ipv4, 0) & 0xf <= 5 {
            return true;
        }
        buf_skip(buf, ((load8(ipv4, 0) & 0xf) - 5) * 4)
    }

    #[inline(never)]
    fn ipv4_is_fragment(ip: *const u8) -> bool {
        let frag_off = low16(load16(ip, 6)) & 0x1FFF_u16.to_be();
        (low16(load16(ip, 6)) & 0x2000_u16.to_be()) != 0 || frag_off > 0
    }

    #[inline(always)]
    fn pkt_parse_ipv4(pkt: &mut Buf, scratch: *mut u8) -> *mut u8 {
        let ipv4 = buf_assign(pkt, 20, scratch);
        if ipv4.is_null() {
            return ptr::null_mut();
        }
        if load8(ipv4, 0) & 0xf < 5 {
            return ptr::null_mut();
        }
        if !pkt_skip_ipv4_options(pkt, ipv4) {
            return ptr::null_mut();
        }
        ipv4
    }

    #[inline(never)]
    fn pkt_parse_icmp_l4_ports(pkt: &mut Buf, ports: *mut u8) -> bool {
        if !buf_copy(pkt, ports, 4) {
            return false;
        }
        let dst = load16(ports, 0);
        store16(ports, 0, load16(ports, 2));
        store16(ports, 2, dst);
        true
    }

    #[inline(never)]
    fn pkt_checksum_fold(mut csum: u32) -> u16 {
        csum = (csum & 0xffff) + (csum >> 16);
        csum = (csum & 0xffff) + (csum >> 16);
        low16(u64::from(!csum))
    }

    #[inline(never)]
    fn pkt_ipv4_checksum(iph: *mut u8) {
        store16(iph, 10, 0);
        let mut acc: u32 = 0;
        for i in 0..10_isize {
            acc = acc.wrapping_add(low32(load16(iph, 2 * i)));
        }
        store16(iph, 10, u64::from(pkt_checksum_fold(acc)));
    }

    #[inline(never)]
    fn pkt_skip_ipv6_extension_headers(
        pkt: &mut Buf,
        ipv6: *const u8,
        upper_proto: &mut u8,
        is_fragment: &mut bool,
    ) -> bool {
        let mut exthdr = [0_u8; 2];
        let e = exthdr.as_mut_ptr();
        store8(e, 0, load8(ipv6, 6));
        *is_fragment = false;
        for _i in 0..6 {
            match load8(e, 0) {
                44 | 0 | 43 | 60 | 135 => {
                    if load8(e, 0) == 44 {
                        *is_fragment = true;
                    }
                    if !buf_copy(pkt, e, 2) {
                        return false;
                    }
                    if !buf_skip(pkt, (load8(e, 1) + 1) * 8 - 2) {
                        return false;
                    }
                }
                _ => {
                    *upper_proto = low8(load8(e, 0));
                    return true;
                }
            }
        }
        false
    }

    #[inline(always)]
    fn pkt_parse_ipv6(
        pkt: &mut Buf,
        scratch: *mut u8,
        proto: &mut u8,
        is_fragment: &mut bool,
    ) -> *mut u8 {
        let ipv6 = buf_assign(pkt, 40, scratch);
        if ipv6.is_null() {
            return ptr::null_mut();
        }
        if !pkt_skip_ipv6_extension_headers(pkt, ipv6, proto, is_fragment) {
            return ptr::null_mut();
        }
        ipv6
    }

    #[inline(never)]
    fn get_global_metrics(metrics_map: &'static BpfMap) -> *mut u8 {
        let key: u64 = 0;
        bpf_map_lookup_elem(metrics_map, ptr::from_ref(&key).cast())
    }

    #[inline(never)]
    fn accept_locally(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        encap: *mut u8,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let payload_off = 50 + 4 * low32(load8(encap, 49)).cast_signed();
        let encap_overhead = payload_off - 14;
        if load8(encap, 43) == 41 {
            store16(encap, 12, u64::from(0x86DD_u16.to_be()));
        }
        if bpf_skb_adjust_room(
            skb,
            i64::from(encap_overhead.wrapping_neg()).cast_unsigned(),
            1,
            (1 << 0) | (1 << 5),
        )
        .cast_signed()
            != 0
            || bpf_csum_level(skb, 2).cast_signed() != 0
        {
            return 2;
        }
        low32(bpf_redirect(u64::from(low32(load32(skb, 40))), 1)).cast_signed()
    }

    #[inline(never)]
    fn forward_with_gre(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        encap: *mut u8,
        next_hop: *const u8,
        metrics: *mut u8,
        encapsulation_ip: &u32,
        pulled: &mut [u8],
    ) -> i32 {
        let skb = skb.cast::<u8>();
        inc(metrics, 11);
        let payload_off = 50 + 4 * low32(load8(encap, 49)).cast_signed();
        let encap_overhead = payload_off - 14 - 20;
        let delta: i32 = 4 - encap_overhead;
        let mut proto: u16 = 0x0800;
        let mut mtu_len: u32 = 0;
        let mut ttl: u8 = 0;
        if load8(encap, 43) == 41 {
            proto = 0x86DD;
            let rc = bpf_skb_load_bytes(
                skb,
                u64::from((payload_off + 7).cast_unsigned()),
                &raw mut ttl,
                1,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
            if ttl == 0 {
                inc(metrics, 25);
                return 2;
            }
            ttl = ttl.wrapping_sub(1);
            let rc = bpf_skb_store_bytes(
                skb,
                u64::from((payload_off + 7).cast_unsigned()),
                &raw const ttl,
                1,
                0,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
        } else {
            let rc = bpf_skb_load_bytes(
                skb,
                u64::from((payload_off + 8).cast_unsigned()),
                &raw mut ttl,
                1,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
            if ttl == 0 {
                inc(metrics, 25);
                return 2;
            }
            let rc = bpf_l3_csum_replace(
                skb,
                u64::from((payload_off + 10).cast_unsigned()),
                u64::from(ttl),
                i64::from(i32::from(ttl) - 1).cast_unsigned(),
                2,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
            ttl = ttl.wrapping_sub(1);
            let rc = bpf_skb_store_bytes(
                skb,
                u64::from((payload_off + 8).cast_unsigned()),
                &raw const ttl,
                1,
                0,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
        }
        if bpf_check_mtu(
            skb,
            u64::from(low32(load32(skb, 40))),
            &raw mut mtu_len,
            i64::from(delta).cast_unsigned(),
            0,
        )
        .cast_signed()
            != 0
        {
            inc(metrics, 26);
            return 2;
        }
        if bpf_skb_adjust_room(
            skb,
            i64::from(delta).cast_unsigned(),
            0,
            (1 << 0) | (1 << 5),
        )
        .cast_signed()
            != 0
            || bpf_csum_level(skb, 1).cast_signed() != 0
        {
            inc(metrics, 23);
            return 2;
        }
        if bpf_skb_pull_data(skb, 38).cast_signed() != 0 {
            inc(metrics, 24);
            return 2;
        }
        let range = pulled.as_mut_ptr_range();
        let mut pkt = Buf {
            skb: skb.cast(),
            data: range.start,
            head: range.start,
            tail: range.end,
        };
        let encap_gre = buf_assign(&mut pkt, 38, ptr::null_mut());
        if encap_gre.is_null() {
            inc(metrics, 24);
            return 2;
        }
        store8(encap_gre, 14 + 9, 47);
        store32(encap_gre, 14 + 16, load32(next_hop, 0));
        store32(encap_gre, 14 + 12, u64::from(*encapsulation_ip));
        store16(
            encap_gre,
            14 + 2,
            u64::from(
                low16(load16(encap_gre, 14 + 2))
                    .swap_bytes()
                    .wrapping_add(low16(i64::from(delta).cast_unsigned()))
                    .to_be(),
            ),
        );
        store16(encap_gre, 34, 0);
        store16(encap_gre, 36, u64::from(proto.to_be()));
        pkt_ipv4_checksum(encap_gre.wrapping_add(14));
        low32(bpf_redirect(u64::from(low32(load32(skb, 40))), 0)).cast_signed()
    }

    #[inline(never)]
    fn forward_to_next_hop(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        encap: *mut u8,
        next_hop: *const u8,
        metrics: *mut u8,
        encapsulation_ip: &u32,
        pulled: &mut [u8],
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let mut temp = [0_u8; 6];
        let t = temp.as_mut_ptr();
        for i in 0..6_isize {
            store8(t, i, load8(encap, i));
        }
        for i in 0..6_isize {
            store8(encap, i, load8(encap, 6 + i));
        }
        for i in 0..6_isize {
            store8(encap, 6 + i, load8(t, i));
        }
        if i64::from(low32(load8(encap, 48)))
            == i64::from(low32(load8(encap, 49))) - 1
            && (load8(encap, 46) >> 2) & 1 != 0
        {
            return forward_with_gre(
                skb.cast(),
                encap,
                next_hop,
                metrics,
                encapsulation_ip,
                pulled,
            );
        }
        inc(metrics, 10);
        let old_saddr = load32(encap, 26);
        store32(encap, 26, load32(encap, 30));
        store32(encap, 30, load32(next_hop, 0));
        if load8(encap, 48) < load8(encap, 49) {
            store8(encap, 48, load8(encap, 48) + 1);
        }
        let off: u64 = 14 + 10;
        let ret = low32(
            bpf_l3_csum_replace(
                skb,
                u64::from(low32(off)),
                old_saddr,
                load32(next_hop, 0),
                4,
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        if ret < 0 {
            return 2;
        }
        low32(bpf_redirect(u64::from(low32(load32(skb, 40))), 0)).cast_signed()
    }

    #[inline(never)]
    fn skip_next_hops(pkt: &mut Buf, n: i32) -> i32 {
        match n {
            1 => {
                if !buf_skip(pkt, 4) {
                    return 2;
                }
                -1
            }
            0 => -1,
            _ => 2,
        }
    }

    #[inline(never)]
    fn get_next_hop(pkt: &mut Buf, encap: *const u8, next_hop: *mut u8) -> i32 {
        if load8(encap, 48) > load8(encap, 49) {
            return 2;
        }
        let ret = skip_next_hops(pkt, low32(load8(encap, 48)).cast_signed());
        if ret != -1 {
            return ret;
        }
        if load8(encap, 48) == load8(encap, 49) {
            store32(next_hop, 0, 0);
            return -1;
        }
        if !buf_copy(pkt, next_hop, 4) {
            return 2;
        }
        skip_next_hops(
            pkt,
            low32(load8(encap, 49)).cast_signed()
                - low32(load8(encap, 48)).cast_signed()
                - 1,
        )
    }

    #[inline(never)]
    fn fill_tuple(
        tuple: *mut u8,
        iph: *const u8,
        iphlen: u64,
        sport: u64,
        dport: u64,
    ) -> u64 {
        match iphlen {
            20 => {
                store32(tuple, 4, load32(iph, 16));
                store32(tuple, 0, load32(iph, 12));
                store16(tuple, 8, sport);
                store16(tuple, 10, dport);
                12
            }
            40 => {
                for i in 0..4_isize {
                    store32(tuple, 16 + 4 * i, load32(iph, 24 + 4 * i));
                    store32(tuple, 4 * i, load32(iph, 8 + 4 * i));
                }
                store16(tuple, 32, sport);
                store16(tuple, 34, dport);
                36
            }
            _ => 0,
        }
    }

    #[inline(never)]
    fn classify_tcp(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        tuple: *const u8,
        tuplen: u64,
        iph: *const u8,
        tcp: *const u8,
    ) -> u32 {
        let sk = bpf_skc_lookup_tcp(
            skb.cast(),
            tuple,
            u64::from(low32(tuplen)),
            u64::MAX,
            0,
        );
        if sk.is_null() {
            return 1;
        }
        if load32(sk.cast(), 72) != 10 {
            bpf_sk_release(sk);
            return 5;
        }
        if !iph.is_null() && !tcp.is_null() {
            let mut iphlen: u64 = 20;
            if tuplen == 36 {
                iphlen = 40;
            }
            if bpf_tcp_check_syncookie(
                sk,
                iph,
                u64::from(low32(iphlen)),
                tcp,
                20,
            )
            .cast_signed()
                == 0
            {
                bpf_sk_release(sk);
                return 4;
            }
        }
        bpf_sk_release(sk);
        1
    }

    #[inline(never)]
    fn classify_udp(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        tuple: *const u8,
        tuplen: u64,
    ) -> u32 {
        let sk = bpf_sk_lookup_udp(
            skb.cast(),
            tuple,
            u64::from(low32(tuplen)),
            u64::MAX,
            0,
        );
        if sk.is_null() {
            return 1;
        }
        if load32(sk.cast(), 72) == 1 {
            bpf_sk_release(sk.cast());
            return 5;
        }
        bpf_sk_release(sk.cast());
        1
    }

    #[inline(never)]
    fn classify_icmp(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        proto: u8,
        tuple: *const u8,
        tuplen: u64,
        metrics: *mut u8,
    ) -> u32 {
        match proto {
            6 => classify_tcp(skb, tuple, tuplen, ptr::null(), ptr::null()),
            17 => classify_udp(skb, tuple, tuplen),
            _ => {
                inc(metrics, 16);
                0
            }
        }
    }

    #[inline(never)]
    fn process_icmpv4(pkt: &mut Buf, metrics: *mut u8) -> u32 {
        let mut icmp = [0_u8; 8];
        if !buf_copy(pkt, icmp.as_mut_ptr(), 8) {
            inc(metrics, 16);
            return 0;
        }
        if icmp[0] == 0 {
            inc(metrics, 21);
            return 0;
        }
        if icmp[0] == 8 {
            return 2;
        }
        if icmp[0] != 3 || icmp[1] != 4 {
            inc(metrics, 17);
            return 0;
        }
        let mut ip4 = [0_u8; 20];
        let ipv4 = pkt_parse_ipv4(pkt, ip4.as_mut_ptr());
        if ipv4.is_null() {
            inc(metrics, 18);
            return 0;
        }
        let mut tuple = [0_u8; 36];
        let t = tuple.as_mut_ptr();
        store32(t, 0, load32(ipv4, 16));
        store32(t, 4, load32(ipv4, 12));
        if !pkt_parse_icmp_l4_ports(pkt, t.wrapping_add(8)) {
            inc(metrics, 18);
            return 0;
        }
        classify_icmp(pkt.skb, low8(load8(ipv4, 9)), t, 12, metrics)
    }

    #[inline(never)]
    fn process_icmpv6(pkt: &mut Buf, metrics: *mut u8) -> u32 {
        let mut icmp6 = [0_u8; 8];
        if !buf_copy(pkt, icmp6.as_mut_ptr(), 8) {
            inc(metrics, 16);
            return 0;
        }
        if icmp6[0] == 129 {
            inc(metrics, 21);
            return 0;
        }
        if icmp6[0] == 128 {
            return 2;
        }
        if icmp6[0] != 2 {
            inc(metrics, 17);
            return 0;
        }
        let mut is_fragment = false;
        let mut l4_proto: u8 = 0;
        let mut ipv6_buf = [0_u8; 40];
        let ipv6 = pkt_parse_ipv6(
            pkt,
            ipv6_buf.as_mut_ptr(),
            &mut l4_proto,
            &mut is_fragment,
        );
        if ipv6.is_null() {
            inc(metrics, 18);
            return 0;
        }
        if is_fragment {
            inc(metrics, 15);
            return 0;
        }
        let mut tuple = [0_u8; 36];
        let t = tuple.as_mut_ptr();
        for i in 0..4_isize {
            store32(t, 4 * i, load32(ipv6, 24 + 4 * i));
            store32(t, 16 + 4 * i, load32(ipv6, 8 + 4 * i));
        }
        if !pkt_parse_icmp_l4_ports(pkt, t.wrapping_add(32)) {
            inc(metrics, 18);
            return 0;
        }
        classify_icmp(pkt.skb, l4_proto, t, 36, metrics)
    }

    #[inline(never)]
    fn process_tcp(
        pkt: &mut Buf,
        iph: *const u8,
        iphlen: u64,
        metrics: *mut u8,
    ) -> u32 {
        inc(metrics, 3);
        let mut tcp_buf = [0_u8; 20];
        let tcp = buf_assign(pkt, 20, tcp_buf.as_mut_ptr());
        if tcp.is_null() {
            inc(metrics, 19);
            return 0;
        }
        if (load8(tcp, 13) >> 1) & 1 != 0 {
            return 3;
        }
        let mut tuple = [0_u8; 36];
        let tuplen = fill_tuple(
            tuple.as_mut_ptr(),
            iph,
            iphlen,
            load16(tcp, 0),
            load16(tcp, 2),
        );
        classify_tcp(pkt.skb, tuple.as_ptr(), tuplen, iph, tcp)
    }

    #[inline(never)]
    fn process_udp(
        pkt: &mut Buf,
        iph: *const u8,
        iphlen: u64,
        metrics: *mut u8,
    ) -> u32 {
        inc(metrics, 4);
        let mut udp_buf = [0_u8; 8];
        let udph = buf_assign(pkt, 8, udp_buf.as_mut_ptr());
        if udph.is_null() {
            inc(metrics, 20);
            return 0;
        }
        let mut tuple = [0_u8; 36];
        let tuplen = fill_tuple(
            tuple.as_mut_ptr(),
            iph,
            iphlen,
            load16(udph, 0),
            load16(udph, 2),
        );
        classify_udp(pkt.skb, tuple.as_ptr(), tuplen)
    }

    #[inline(never)]
    fn process_ipv4(pkt: &mut Buf, metrics: *mut u8) -> u32 {
        inc(metrics, 1);
        let mut ip4 = [0_u8; 20];
        let ipv4 = pkt_parse_ipv4(pkt, ip4.as_mut_ptr());
        if ipv4.is_null() {
            inc(metrics, 14);
            return 0;
        }
        if load8(ipv4, 0) >> 4 != 4 {
            inc(metrics, 14);
            return 0;
        }
        if ipv4_is_fragment(ipv4) {
            inc(metrics, 15);
            return 0;
        }
        match load8(ipv4, 9) {
            1 => process_icmpv4(pkt, metrics),
            6 => process_tcp(pkt, ipv4, 20, metrics),
            17 => process_udp(pkt, ipv4, 20, metrics),
            _ => {
                inc(metrics, 13);
                0
            }
        }
    }

    #[inline(never)]
    fn process_ipv6(pkt: &mut Buf, metrics: *mut u8) -> u32 {
        inc(metrics, 2);
        let mut l4_proto: u8 = 0;
        let mut is_fragment = false;
        let mut ipv6_buf = [0_u8; 40];
        let ipv6 = pkt_parse_ipv6(
            pkt,
            ipv6_buf.as_mut_ptr(),
            &mut l4_proto,
            &mut is_fragment,
        );
        if ipv6.is_null() {
            inc(metrics, 14);
            return 0;
        }
        if load8(ipv6, 0) >> 4 != 6 {
            inc(metrics, 14);
            return 0;
        }
        if is_fragment {
            inc(metrics, 15);
            return 0;
        }
        match l4_proto {
            58 => process_icmpv6(pkt, metrics),
            6 => process_tcp(pkt, ipv6, 40, metrics),
            17 => process_udp(pkt, ipv6, 40, metrics),
            _ => {
                inc(metrics, 13);
                0
            }
        }
    }

    #[inline(never)]
    fn cls_redirect(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
        pulled: &mut [u8],
        encapsulation_port: &u16,
        encapsulation_ip: &u32,
    ) -> u64 {
        let metrics_map = &METRICS_MAP;
        let skb = ptr::from_ref(context).cast::<u8>();
        let metrics = get_global_metrics(metrics_map);
        if metrics.is_null() {
            return 2;
        }
        inc(metrics, 0);
        if load32(skb, 16) != u64::from(0x0800_u16.to_be()) {
            return 0;
        }
        if bpf_skb_pull_data(skb, 50).cast_signed() != 0 {
            return 0;
        }
        let range = packet.as_mut_ptr_range();
        let mut pkt = Buf {
            skb: skb.cast(),
            data: range.start,
            head: range.start,
            tail: range.end,
        };
        let encap = buf_assign(&mut pkt, 50, ptr::null_mut());
        if encap.is_null() {
            return 0;
        }
        if load8(encap, 14) & 0xf != 5 {
            return 0;
        }
        if load32(encap, 30) != u64::from(*encapsulation_ip)
            || load8(encap, 23) != 17
        {
            return 0;
        }
        if load16(encap, 36) != u64::from(*encapsulation_port) {
            return 0;
        }
        if ipv4_is_fragment(encap.wrapping_add(14)) {
            inc(metrics, 15);
            return 2;
        }
        if (load8(encap, 42) >> 6) & 3 != 0 {
            inc(metrics, 22);
            return 2;
        }
        if (load8(encap, 42) >> 5) & 1 != 0 {
            inc(metrics, 22);
            return 2;
        }
        if load16(encap, 44) != 0 {
            inc(metrics, 22);
            return 2;
        }
        if load8(encap, 42) & 0x1f != 4 / 4 + load8(encap, 49) {
            inc(metrics, 22);
            return 2;
        }
        if (load8(encap, 46) >> 4) & 0xf != 0 {
            inc(metrics, 22);
            return 2;
        }
        if load8(encap, 47) != 0 {
            return 2;
        }
        let mut next_hop = [0_u8; 4];
        let nh = next_hop.as_mut_ptr();
        let ret = get_next_hop(&mut pkt, encap, nh);
        if ret != -1 {
            return i64::from(ret).cast_unsigned();
        }
        if load32(nh, 0) == 0 {
            inc(metrics, 7);
            return i64::from(accept_locally(skb.cast(), encap))
                .cast_unsigned();
        }
        let verdict = match load8(encap, 43) {
            4 => process_ipv4(&mut pkt, metrics),
            41 => process_ipv6(&mut pkt, metrics),
            _ => {
                inc(metrics, 12);
                return 2;
            }
        };
        match verdict {
            0 => return 2,
            1 => {
                return i64::from(forward_to_next_hop(
                    skb.cast(),
                    encap,
                    nh,
                    metrics,
                    encapsulation_ip,
                    pulled,
                ))
                .cast_unsigned();
            }
            2 => inc(metrics, 8),
            3 => {
                if (load8(encap, 46) >> 3) & 1 != 0 {
                    return i64::from(forward_to_next_hop(
                        skb.cast(),
                        encap,
                        nh,
                        metrics,
                        encapsulation_ip,
                        pulled,
                    ))
                    .cast_unsigned();
                }
                inc(metrics, 5);
            }
            4 => inc(metrics, 6),
            5 => inc(metrics, 9),
            _ => {}
        }
        i64::from(accept_locally(skb.cast(), encap)).cast_unsigned()
    }

    pending!(cls_redirect => [LinuxSafe, XDP]);
};

/// `progs/test_cls_redirect_dynptr.c:835`, `cls_redirect`, the program of
/// `progs/test_cls_redirect.c` over the skb dynptr `dynptr`
/// (`bpf_dynptr_from_skb(skb, 0, &dynptr)`), its functions plain `static`
/// ones: the 50-byte encapsulation header is the read-write
/// `bpf_dynptr_slice_rdwr(&dynptr, 0, encap_buffer, sizeof(encap_buffer))`
/// (`TC_ACT_OK` for a null slice, written back through `bpf_dynptr_write`
/// where the slice answers the zeroed buffer), and every inner header is
/// copied through `bpf_dynptr_read` at the offset `off` the parsers carry
/// (`__u64 *offset`, moved past each header, the IPv4 options, the IPv6
/// extension headers and the skipped next hops), into locals of `struct
/// iphdr`, `struct ipv6hdr`, `struct icmphdr`, `struct icmp6hdr`, `struct
/// tcphdr` and `struct udphdr`, the IP header handed to the TCP and UDP
/// parsers through `struct iphdr_info` (`hdr`, `len`); `forward_with_gre`
/// rewrites the 38-byte `encap_gre_t` through `bpf_dynptr_slice_rdwr` into
/// the zeroed `encap_buffer` past `bpf_skb_pull_data`, written back through
/// `bpf_dynptr_write` where the slice answers the buffer.
/// `prog_tests/cls_redirect.c` states `ASSERT_OK(err, "skel_load")` on
/// `test_cls_redirect_dynptr__load(skel)`: the kernel loads the program.
const _: () = {
    static METRICS_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 216, 1, 0);

    #[repr(C)]
    struct IphdrInfo {
        hdr: *const u8,
        len: u64,
    }

    #[inline(always)]
    fn inc(metrics: *mut u8, field: isize) {
        store64(
            metrics,
            8 * field,
            load64(metrics, 8 * field).wrapping_add(1),
        );
    }

    fn ipv4_is_fragment(ip: *const u8) -> bool {
        let frag_off = low16(load16(ip, 6)) & 0x1FFF_u16.to_be();
        (low16(load16(ip, 6)) & 0x2000_u16.to_be()) != 0 || frag_off > 0
    }

    fn pkt_parse_ipv4(
        dynptr: *const u8,
        offset: &mut u64,
        iphdr: *mut u8,
    ) -> i32 {
        if bpf_dynptr_read(iphdr, 20, dynptr, u64::from(low32(*offset)), 0)
            .cast_signed()
            != 0
        {
            return -1;
        }
        *offset += 20;
        if load8(iphdr, 0) & 0xf < 5 {
            return -1;
        }
        *offset += ((load8(iphdr, 0) & 0xf) - 5) * 4;
        0
    }

    fn pkt_parse_icmp_l4_ports(
        dynptr: *const u8,
        offset: &mut u64,
        ports: *mut u8,
    ) -> bool {
        if bpf_dynptr_read(ports, 4, dynptr, u64::from(low32(*offset)), 0)
            .cast_signed()
            != 0
        {
            return false;
        }
        *offset += 4;
        let dst = load16(ports, 0);
        store16(ports, 0, load16(ports, 2));
        store16(ports, 2, dst);
        true
    }

    fn pkt_checksum_fold(mut csum: u32) -> u16 {
        csum = (csum & 0xffff) + (csum >> 16);
        csum = (csum & 0xffff) + (csum >> 16);
        low16(u64::from(!csum))
    }

    fn pkt_ipv4_checksum(iph: *mut u8) {
        store16(iph, 10, 0);
        let mut acc: u32 = 0;
        for i in 0..10_isize {
            acc = acc.wrapping_add(low32(load16(iph, 2 * i)));
        }
        store16(iph, 10, u64::from(pkt_checksum_fold(acc)));
    }

    fn pkt_skip_ipv6_extension_headers(
        dynptr: *const u8,
        offset: &mut u64,
        ipv6: *const u8,
        upper_proto: &mut u8,
        is_fragment: &mut bool,
    ) -> bool {
        let mut exthdr = [0_u8; 2];
        let e = exthdr.as_mut_ptr();
        store8(e, 0, load8(ipv6, 6));
        *is_fragment = false;
        for _i in 0..6 {
            match load8(e, 0) {
                44 | 0 | 43 | 60 | 135 => {
                    if load8(e, 0) == 44 {
                        *is_fragment = true;
                    }
                    if bpf_dynptr_read(
                        e,
                        2,
                        dynptr,
                        u64::from(low32(*offset)),
                        0,
                    )
                    .cast_signed()
                        != 0
                    {
                        return false;
                    }
                    *offset += (load8(e, 1) + 1) * 8;
                }
                _ => {
                    *upper_proto = low8(load8(e, 0));
                    return true;
                }
            }
        }
        false
    }

    fn pkt_parse_ipv6(
        dynptr: *const u8,
        offset: &mut u64,
        ipv6: *mut u8,
        proto: &mut u8,
        is_fragment: &mut bool,
    ) -> i32 {
        if bpf_dynptr_read(ipv6, 40, dynptr, u64::from(low32(*offset)), 0)
            .cast_signed()
            != 0
        {
            return -1;
        }
        *offset += 40;
        if !pkt_skip_ipv6_extension_headers(
            dynptr,
            offset,
            ipv6,
            proto,
            is_fragment,
        ) {
            return -1;
        }
        0
    }

    fn get_global_metrics(metrics_map: &'static BpfMap) -> *mut u8 {
        let key: u64 = 0;
        bpf_map_lookup_elem(metrics_map, ptr::from_ref(&key).cast())
    }

    fn accept_locally(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        encap: *mut u8,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let payload_off = 50 + 4 * low32(load8(encap, 49)).cast_signed();
        let encap_overhead = payload_off - 14;
        if load8(encap, 43) == 41 {
            store16(encap, 12, u64::from(0x86DD_u16.to_be()));
        }
        if bpf_skb_adjust_room(
            skb,
            i64::from(encap_overhead.wrapping_neg()).cast_unsigned(),
            1,
            (1 << 0) | (1 << 5),
        )
        .cast_signed()
            != 0
            || bpf_csum_level(skb, 2).cast_signed() != 0
        {
            return 2;
        }
        low32(bpf_redirect(u64::from(low32(load32(skb, 40))), 1)).cast_signed()
    }

    fn forward_with_gre(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        dynptr: *const u8,
        encap: *mut u8,
        next_hop: *const u8,
        metrics: *mut u8,
        encapsulation_ip: &u32,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let payload_off = 50 + 4 * low32(load8(encap, 49)).cast_signed();
        let encap_overhead = payload_off - 14 - 20;
        let delta: i32 = 4 - encap_overhead;
        let mut encap_buffer = [0_u8; 38];
        let eb = encap_buffer.as_mut_ptr();
        let mut proto: u16 = 0x0800;
        let mut mtu_len: u32 = 0;
        let mut ttl: u8 = 0;
        inc(metrics, 11);
        if load8(encap, 43) == 41 {
            proto = 0x86DD;
            let rc = bpf_skb_load_bytes(
                skb,
                u64::from((payload_off + 7).cast_unsigned()),
                &raw mut ttl,
                1,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
            if ttl == 0 {
                inc(metrics, 25);
                return 2;
            }
            ttl = ttl.wrapping_sub(1);
            let rc = bpf_skb_store_bytes(
                skb,
                u64::from((payload_off + 7).cast_unsigned()),
                &raw const ttl,
                1,
                0,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
        } else {
            let rc = bpf_skb_load_bytes(
                skb,
                u64::from((payload_off + 8).cast_unsigned()),
                &raw mut ttl,
                1,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
            if ttl == 0 {
                inc(metrics, 25);
                return 2;
            }
            let rc = bpf_l3_csum_replace(
                skb,
                u64::from((payload_off + 10).cast_unsigned()),
                u64::from(ttl),
                i64::from(i32::from(ttl) - 1).cast_unsigned(),
                2,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
            ttl = ttl.wrapping_sub(1);
            let rc = bpf_skb_store_bytes(
                skb,
                u64::from((payload_off + 8).cast_unsigned()),
                &raw const ttl,
                1,
                0,
            )
            .cast_signed();
            if rc != 0 {
                inc(metrics, 22);
                return 2;
            }
        }
        if bpf_check_mtu(
            skb,
            u64::from(low32(load32(skb, 40))),
            &raw mut mtu_len,
            i64::from(delta).cast_unsigned(),
            0,
        )
        .cast_signed()
            != 0
        {
            inc(metrics, 26);
            return 2;
        }
        if bpf_skb_adjust_room(
            skb,
            i64::from(delta).cast_unsigned(),
            0,
            (1 << 0) | (1 << 5),
        )
        .cast_signed()
            != 0
            || bpf_csum_level(skb, 1).cast_signed() != 0
        {
            inc(metrics, 23);
            return 2;
        }
        if bpf_skb_pull_data(skb, 38).cast_signed() != 0 {
            inc(metrics, 24);
            return 2;
        }
        let encap_gre = bpf_dynptr_slice_rdwr(dynptr, 0, eb, 38);
        if encap_gre.is_null() {
            inc(metrics, 24);
            return 2;
        }
        store8(encap_gre, 14 + 9, 47);
        store32(encap_gre, 14 + 16, load32(next_hop, 0));
        store32(encap_gre, 14 + 12, u64::from(*encapsulation_ip));
        store16(
            encap_gre,
            14 + 2,
            u64::from(
                low16(load16(encap_gre, 14 + 2))
                    .swap_bytes()
                    .wrapping_add(low16(i64::from(delta).cast_unsigned()))
                    .to_be(),
            ),
        );
        store16(encap_gre, 34, 0);
        store16(encap_gre, 36, u64::from(proto.to_be()));
        pkt_ipv4_checksum(encap_gre.wrapping_add(14));
        if encap_gre == eb {
            bpf_dynptr_write(dynptr, 0, eb, 38, 0);
        }
        low32(bpf_redirect(u64::from(low32(load32(skb, 40))), 0)).cast_signed()
    }

    fn forward_to_next_hop(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        dynptr: *const u8,
        encap: *mut u8,
        next_hop: *const u8,
        metrics: *mut u8,
        encapsulation_ip: &u32,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let mut temp = [0_u8; 6];
        let t = temp.as_mut_ptr();
        for i in 0..6_isize {
            store8(t, i, load8(encap, i));
        }
        for i in 0..6_isize {
            store8(encap, i, load8(encap, 6 + i));
        }
        for i in 0..6_isize {
            store8(encap, 6 + i, load8(t, i));
        }
        if i64::from(low32(load8(encap, 48)))
            == i64::from(low32(load8(encap, 49))) - 1
            && (load8(encap, 46) >> 2) & 1 != 0
        {
            return forward_with_gre(
                skb.cast(),
                dynptr,
                encap,
                next_hop,
                metrics,
                encapsulation_ip,
            );
        }
        inc(metrics, 10);
        let old_saddr = load32(encap, 26);
        store32(encap, 26, load32(encap, 30));
        store32(encap, 30, load32(next_hop, 0));
        if load8(encap, 48) < load8(encap, 49) {
            store8(encap, 48, load8(encap, 48) + 1);
        }
        let off: u64 = 14 + 10;
        let ret = low32(
            bpf_l3_csum_replace(
                skb,
                u64::from(low32(off)),
                old_saddr,
                load32(next_hop, 0),
                4,
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        if ret < 0 {
            return 2;
        }
        low32(bpf_redirect(u64::from(low32(load32(skb, 40))), 0)).cast_signed()
    }

    fn skip_next_hops(offset: &mut u64, n: i32) -> i32 {
        match n {
            1 => {
                *offset += 4;
                -1
            }
            0 => -1,
            _ => 2,
        }
    }

    fn get_next_hop(
        dynptr: *const u8,
        offset: &mut u64,
        encap: *const u8,
        next_hop: *mut u8,
    ) -> i32 {
        if load8(encap, 48) > load8(encap, 49) {
            return 2;
        }
        let ret = skip_next_hops(offset, low32(load8(encap, 48)).cast_signed());
        if ret != -1 {
            return ret;
        }
        if load8(encap, 48) == load8(encap, 49) {
            store32(next_hop, 0, 0);
            return -1;
        }
        if bpf_dynptr_read(next_hop, 4, dynptr, u64::from(low32(*offset)), 0)
            .cast_signed()
            != 0
        {
            return 2;
        }
        *offset += 4;
        skip_next_hops(
            offset,
            low32(load8(encap, 49)).cast_signed()
                - low32(load8(encap, 48)).cast_signed()
                - 1,
        )
    }

    fn fill_tuple(
        tuple: *mut u8,
        iph: *const u8,
        iphlen: u64,
        sport: u64,
        dport: u64,
    ) -> u64 {
        match iphlen {
            20 => {
                store32(tuple, 4, load32(iph, 16));
                store32(tuple, 0, load32(iph, 12));
                store16(tuple, 8, sport);
                store16(tuple, 10, dport);
                12
            }
            40 => {
                for i in 0..4_isize {
                    store32(tuple, 16 + 4 * i, load32(iph, 24 + 4 * i));
                    store32(tuple, 4 * i, load32(iph, 8 + 4 * i));
                }
                store16(tuple, 32, sport);
                store16(tuple, 34, dport);
                36
            }
            _ => 0,
        }
    }

    fn classify_tcp(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        tuple: *const u8,
        tuplen: u64,
        iph: *const u8,
        tcp: *const u8,
    ) -> u32 {
        let skb = skb.cast::<u8>();
        let sk = bpf_skc_lookup_tcp(
            skb,
            tuple,
            u64::from(low32(tuplen)),
            u64::MAX,
            0,
        );
        if sk.is_null() {
            return 1;
        }
        if load32(sk.cast(), 72) != 10 {
            bpf_sk_release(sk);
            return 5;
        }
        if !iph.is_null() && !tcp.is_null() {
            let mut iphlen: u64 = 20;
            if tuplen == 36 {
                iphlen = 40;
            }
            if bpf_tcp_check_syncookie(
                sk,
                iph,
                u64::from(low32(iphlen)),
                tcp,
                20,
            )
            .cast_signed()
                == 0
            {
                bpf_sk_release(sk);
                return 4;
            }
        }
        bpf_sk_release(sk);
        1
    }

    fn classify_udp(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        tuple: *const u8,
        tuplen: u64,
    ) -> u32 {
        let skb = skb.cast::<u8>();
        let sk = bpf_sk_lookup_udp(
            skb,
            tuple,
            u64::from(low32(tuplen)),
            u64::MAX,
            0,
        );
        if sk.is_null() {
            return 1;
        }
        if load32(sk.cast(), 72) == 1 {
            bpf_sk_release(sk.cast());
            return 5;
        }
        bpf_sk_release(sk.cast());
        1
    }

    fn classify_icmp(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        proto: u8,
        tuple: *const u8,
        tuplen: u64,
        metrics: *mut u8,
    ) -> u32 {
        let skb = skb.cast::<u8>();
        match proto {
            6 => classify_tcp(
                skb.cast(),
                tuple,
                tuplen,
                ptr::null(),
                ptr::null(),
            ),
            17 => classify_udp(skb.cast(), tuple, tuplen),
            _ => {
                inc(metrics, 16);
                0
            }
        }
    }

    fn process_icmpv4(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        dynptr: *const u8,
        offset: &mut u64,
        metrics: *mut u8,
    ) -> u32 {
        let skb = skb.cast::<u8>();
        let mut icmp = [0_u8; 8];
        let mut ipv4 = [0_u8; 20];
        if bpf_dynptr_read(
            icmp.as_mut_ptr(),
            8,
            dynptr,
            u64::from(low32(*offset)),
            0,
        )
        .cast_signed()
            != 0
        {
            inc(metrics, 16);
            return 0;
        }
        *offset += 8;
        if icmp[0] == 0 {
            inc(metrics, 21);
            return 0;
        }
        if icmp[0] == 8 {
            return 2;
        }
        if icmp[0] != 3 || icmp[1] != 4 {
            inc(metrics, 17);
            return 0;
        }
        if pkt_parse_ipv4(dynptr, offset, ipv4.as_mut_ptr()) != 0 {
            inc(metrics, 18);
            return 0;
        }
        let mut tuple = [0_u8; 36];
        let t = tuple.as_mut_ptr();
        store32(t, 0, load32(ipv4.as_ptr(), 16));
        store32(t, 4, load32(ipv4.as_ptr(), 12));
        if !pkt_parse_icmp_l4_ports(dynptr, offset, t.wrapping_add(8)) {
            inc(metrics, 18);
            return 0;
        }
        classify_icmp(skb.cast(), ipv4[9], t, 12, metrics)
    }

    fn process_icmpv6(
        dynptr: *const u8,
        offset: &mut u64,
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        metrics: *mut u8,
    ) -> u32 {
        let skb = skb.cast::<u8>();
        let mut tuple = [0_u8; 36];
        let t = tuple.as_mut_ptr();
        let mut ipv6 = [0_u8; 40];
        let mut icmp6 = [0_u8; 8];
        let mut is_fragment = false;
        let mut l4_proto: u8 = 0;
        if bpf_dynptr_read(
            icmp6.as_mut_ptr(),
            8,
            dynptr,
            u64::from(low32(*offset)),
            0,
        )
        .cast_signed()
            != 0
        {
            inc(metrics, 16);
            return 0;
        }
        *offset += 8;
        if icmp6[0] == 129 {
            inc(metrics, 21);
            return 0;
        }
        if icmp6[0] == 128 {
            return 2;
        }
        if icmp6[0] != 2 {
            inc(metrics, 17);
            return 0;
        }
        if pkt_parse_ipv6(
            dynptr,
            offset,
            ipv6.as_mut_ptr(),
            &mut l4_proto,
            &mut is_fragment,
        ) != 0
        {
            inc(metrics, 18);
            return 0;
        }
        if is_fragment {
            inc(metrics, 15);
            return 0;
        }
        for i in 0..4_isize {
            store32(t, 4 * i, load32(ipv6.as_ptr(), 24 + 4 * i));
            store32(t, 16 + 4 * i, load32(ipv6.as_ptr(), 8 + 4 * i));
        }
        if !pkt_parse_icmp_l4_ports(dynptr, offset, t.wrapping_add(32)) {
            inc(metrics, 18);
            return 0;
        }
        classify_icmp(skb.cast(), l4_proto, t, 36, metrics)
    }

    fn process_tcp(
        dynptr: *const u8,
        offset: &mut u64,
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        info: &IphdrInfo,
        metrics: *mut u8,
    ) -> u32 {
        let skb = skb.cast::<u8>();
        let mut tuple = [0_u8; 36];
        let mut tcp = [0_u8; 20];
        inc(metrics, 3);
        if bpf_dynptr_read(
            tcp.as_mut_ptr(),
            20,
            dynptr,
            u64::from(low32(*offset)),
            0,
        )
        .cast_signed()
            != 0
        {
            inc(metrics, 19);
            return 0;
        }
        *offset += 20;
        if (tcp[13] >> 1) & 1 != 0 {
            return 3;
        }
        let tuplen = fill_tuple(
            tuple.as_mut_ptr(),
            info.hdr,
            info.len,
            load16(tcp.as_ptr(), 0),
            load16(tcp.as_ptr(), 2),
        );
        classify_tcp(skb.cast(), tuple.as_ptr(), tuplen, info.hdr, tcp.as_ptr())
    }

    fn process_udp(
        dynptr: *const u8,
        offset: &mut u64,
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        info: &IphdrInfo,
        metrics: *mut u8,
    ) -> u32 {
        let skb = skb.cast::<u8>();
        let mut tuple = [0_u8; 36];
        let mut udph = [0_u8; 8];
        inc(metrics, 4);
        if bpf_dynptr_read(
            udph.as_mut_ptr(),
            8,
            dynptr,
            u64::from(low32(*offset)),
            0,
        )
        .cast_signed()
            != 0
        {
            inc(metrics, 20);
            return 0;
        }
        *offset += 8;
        let tuplen = fill_tuple(
            tuple.as_mut_ptr(),
            info.hdr,
            info.len,
            load16(udph.as_ptr(), 0),
            load16(udph.as_ptr(), 2),
        );
        classify_udp(skb.cast(), tuple.as_ptr(), tuplen)
    }

    fn process_ipv4(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        dynptr: *const u8,
        offset: &mut u64,
        metrics: *mut u8,
    ) -> u32 {
        let skb = skb.cast::<u8>();
        let mut ipv4 = [0_u8; 20];
        let info = IphdrInfo {
            hdr: ipv4.as_ptr(),
            len: 20,
        };
        inc(metrics, 1);
        if pkt_parse_ipv4(dynptr, offset, ipv4.as_mut_ptr()) != 0 {
            inc(metrics, 14);
            return 0;
        }
        if ipv4[0] >> 4 != 4 {
            inc(metrics, 14);
            return 0;
        }
        if ipv4_is_fragment(ipv4.as_ptr()) {
            inc(metrics, 15);
            return 0;
        }
        match ipv4[9] {
            1 => process_icmpv4(skb.cast(), dynptr, offset, metrics),
            6 => process_tcp(dynptr, offset, skb.cast(), &info, metrics),
            17 => process_udp(dynptr, offset, skb.cast(), &info, metrics),
            _ => {
                inc(metrics, 13);
                0
            }
        }
    }

    fn process_ipv6(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        dynptr: *const u8,
        offset: &mut u64,
        metrics: *mut u8,
    ) -> u32 {
        let skb = skb.cast::<u8>();
        let mut ipv6 = [0_u8; 40];
        let info = IphdrInfo {
            hdr: ipv6.as_ptr(),
            len: 40,
        };
        let mut l4_proto: u8 = 0;
        let mut is_fragment = false;
        inc(metrics, 2);
        if pkt_parse_ipv6(
            dynptr,
            offset,
            ipv6.as_mut_ptr(),
            &mut l4_proto,
            &mut is_fragment,
        ) != 0
        {
            inc(metrics, 14);
            return 0;
        }
        if ipv6[0] >> 4 != 6 {
            inc(metrics, 14);
            return 0;
        }
        if is_fragment {
            inc(metrics, 15);
            return 0;
        }
        match l4_proto {
            58 => process_icmpv6(dynptr, offset, skb.cast(), metrics),
            6 => process_tcp(dynptr, offset, skb.cast(), &info, metrics),
            17 => process_udp(dynptr, offset, skb.cast(), &info, metrics),
            _ => {
                inc(metrics, 13);
                0
            }
        }
    }

    #[inline(never)]
    fn cls_redirect(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        encapsulation_port: &u16,
        encapsulation_ip: &u32,
    ) -> u64 {
        let metrics_map = &METRICS_MAP;
        let skb = ptr::from_ref(context).cast::<u8>();
        let mut encap_buffer = [0_u8; 50];
        let eb = encap_buffer.as_mut_ptr();
        let mut dynptr = MaybeUninit::<[u8; 16]>::uninit();
        let mut next_hop = [0_u8; 4];
        let nh = next_hop.as_mut_ptr();
        let mut off: u64 = 0;
        bpf_dynptr_from_skb(skb, 0, dynptr.as_mut_ptr().cast());
        let d = dynptr.as_ptr().cast::<u8>();
        let metrics = get_global_metrics(metrics_map);
        if metrics.is_null() {
            return 2;
        }
        inc(metrics, 0);
        if load32(skb, 16) != u64::from(0x0800_u16.to_be()) {
            return 0;
        }
        if bpf_skb_pull_data(skb, 50).cast_signed() != 0 {
            return 0;
        }
        let encap = bpf_dynptr_slice_rdwr(d, 0, eb, 50);
        if encap.is_null() {
            return 0;
        }
        off += 50;
        if load8(encap, 14) & 0xf != 5 {
            return 0;
        }
        if load32(encap, 30) != u64::from(*encapsulation_ip)
            || load8(encap, 23) != 17
        {
            return 0;
        }
        if load16(encap, 36) != u64::from(*encapsulation_port) {
            return 0;
        }
        if ipv4_is_fragment(encap.wrapping_add(14)) {
            inc(metrics, 15);
            return 2;
        }
        if (load8(encap, 42) >> 6) & 3 != 0 {
            inc(metrics, 22);
            return 2;
        }
        if (load8(encap, 42) >> 5) & 1 != 0 {
            inc(metrics, 22);
            return 2;
        }
        if load16(encap, 44) != 0 {
            inc(metrics, 22);
            return 2;
        }
        if load8(encap, 42) & 0x1f != 4 / 4 + load8(encap, 49) {
            inc(metrics, 22);
            return 2;
        }
        if (load8(encap, 46) >> 4) & 0xf != 0 {
            inc(metrics, 22);
            return 2;
        }
        if load8(encap, 47) != 0 {
            return 2;
        }
        let ret = get_next_hop(d, &mut off, encap, nh);
        if ret != -1 {
            return i64::from(ret).cast_unsigned();
        }
        if load32(nh, 0) == 0 {
            inc(metrics, 7);
            return i64::from(accept_locally(skb.cast(), encap))
                .cast_unsigned();
        }
        let verdict = match load8(encap, 43) {
            4 => process_ipv4(skb.cast(), d, &mut off, metrics),
            41 => process_ipv6(skb.cast(), d, &mut off, metrics),
            _ => {
                inc(metrics, 12);
                return 2;
            }
        };
        match verdict {
            0 => return 2,
            1 => {
                return i64::from(forward_to_next_hop(
                    skb.cast(),
                    d,
                    encap,
                    nh,
                    metrics,
                    encapsulation_ip,
                ))
                .cast_unsigned();
            }
            2 => inc(metrics, 8),
            3 => {
                if (load8(encap, 46) >> 3) & 1 != 0 {
                    return i64::from(forward_to_next_hop(
                        skb.cast(),
                        d,
                        encap,
                        nh,
                        metrics,
                        encapsulation_ip,
                    ))
                    .cast_unsigned();
                }
                inc(metrics, 5);
            }
            4 => inc(metrics, 6),
            5 => inc(metrics, 9),
            _ => {}
        }
        let ret = accept_locally(skb.cast(), encap);
        if encap == eb {
            bpf_dynptr_write(d, 0, eb, 50, 0);
        }
        i64::from(ret).cast_unsigned()
    }

    pending!(cls_redirect => [LinuxSafe, XDP]);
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
    fn xdp_ingress_v6(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        server_id: &mut u32,
    ) -> u64 {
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

    pending!(xdp_ingress_v6 => [LinuxSafe, XDP]);
};

/// `progs/test_parse_tcp_hdr_opt_dynptr.c:75`, `xdp_ingress_v6`, the program
/// of `progs/test_parse_tcp_hdr_opt.c` over the xdp dynptr `ptr`: the TCP
/// header is the slice at 54 into the zeroed 20-byte `buffer` (`XDP_DROP`
/// for a null slice), and the `static` `parse_hdr_opt` slices the 6-byte
/// zeroed `buffer` at `*off` (-1 for a null slice), steps `*off` and
/// `*hdr_bytes_remaining` past `TCPOPT_NOP` and other options, and copies the
/// 4-byte server id at `data + 2` straight into the `.bss` global
/// `server_id`; the program returns `XDP_DROP` for a zero `server_id` and
/// `XDP_PASS` otherwise. `prog_tests/parse_tcp_hdr_opt.c` states
/// `ASSERT_OK_PTR(skel, "skel_open_and_load")` on
/// `test_parse_tcp_hdr_opt_dynptr__open_and_load()`: the kernel loads the
/// program.
const _: () = {
    const TCP_HDR_OPT_KIND_TPR: u32 = 0xFD;
    const TCP_HDR_OPT_LEN_TPR: u32 = 6;
    const TCP_HDR_OPT_MAX_OPT_CHECKS: u32 = 15;

    fn parse_hdr_opt(
        ptr: *const u8,
        off: &mut u32,
        hdr_bytes_remaining: &mut u8,
        server_id: &mut u32,
    ) -> i32 {
        let mut buffer = [0_u8; 6];
        let data =
            bpf_dynptr_slice(ptr, u64::from(*off), buffer.as_mut_ptr(), 6);
        if data.is_null() {
            return -1;
        }
        let kind = low8(load8(data, 0));
        if kind == 0 {
            return -1;
        }
        if kind == 1 {
            *off = off.wrapping_add(1);
            *hdr_bytes_remaining = hdr_bytes_remaining.wrapping_sub(1);
            return 0;
        }
        if *hdr_bytes_remaining < 2 {
            return -1;
        }
        let hdr_len = low8(load8(data, 1));
        if hdr_len > *hdr_bytes_remaining {
            return -1;
        }
        if u32::from(kind) == TCP_HDR_OPT_KIND_TPR {
            if u32::from(hdr_len) != TCP_HDR_OPT_LEN_TPR {
                return -1;
            }
            *server_id = low32(load32(data, 2));
            return 1;
        }
        *off = off.wrapping_add(u32::from(hdr_len));
        *hdr_bytes_remaining = hdr_bytes_remaining.wrapping_sub(hdr_len);
        0
    }

    #[inline(never)]
    fn xdp_ingress_v6(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        server_id: &mut u32,
    ) -> u64 {
        let xdp = ptr::from_ref(context).cast::<u8>();
        let mut buffer = [0_u8; 20];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_xdp(xdp, 0, ptr.as_mut_ptr().cast());
        let mut off: u32 = 14 + 40;
        let tcp_hdr = bpf_dynptr_slice(
            ptr.as_ptr().cast(),
            u64::from(off),
            buffer.as_mut_ptr(),
            20,
        );
        if tcp_hdr.is_null() {
            return 1;
        }
        let tcp_hdr_opt_len =
            low8(((load8(tcp_hdr, 12) >> 4) * 4).wrapping_sub(20));
        if u32::from(tcp_hdr_opt_len) < TCP_HDR_OPT_LEN_TPR {
            return 1;
        }
        let mut hdr_bytes_remaining = tcp_hdr_opt_len;
        off += 20;
        for _i in 0..TCP_HDR_OPT_MAX_OPT_CHECKS {
            let err = parse_hdr_opt(
                ptr.as_ptr().cast(),
                &mut off,
                &mut hdr_bytes_remaining,
                server_id,
            );
            if err != 0 || hdr_bytes_remaining == 0 {
                break;
            }
        }
        if *server_id == 0 {
            return 1;
        }
        2
    }

    pending!(xdp_ingress_v6 => [LinuxSafe, XDP]);
};

/// `progs/test_btf_skc_cls_ingress.c:177`, `cls_ingress` (`tc`), with the
/// `static` `handle_ip_tcp` and `test_syncookie_helper`, over the `.bss`
/// globals `srv_sa6` (`struct sockaddr_in6`, `sin6_port` at 2), `srv_sa4`
/// (`struct sockaddr_in`, `sin_port` at 2), `listen_tp_sport`,
/// `req_sk_sport`, `recv_cookie`, `gen_cookie`, `mss` and `linum`, which
/// `LOG()` sets to its `__LINE__` where it holds zero: the program returns
/// `TC_ACT_OK` (0) on every path; past the 14-byte Ethernet header it takes
/// the 20-byte IPv4 header (`protocol` 9) or the 40-byte IPv6 header
/// (`nexthdr` 6) with the 20-byte TCP header past it whose `dest` (2) equals
/// the port of the server address, checks the 12-byte or 36-byte tuple at
/// `saddr` (12 or 8) against `data_end`, and looks it up with
/// `bpf_skc_lookup_tcp(skb, tuple, tuple_len, BPF_F_CURRENT_NETNS, 0)`; for
/// the `state` (72 of `struct bpf_sock`) `BPF_TCP_NEW_SYN_RECV` (12) it
/// assigns `bpf_skc_to_tcp_request_sock` to the packet and stores its
/// `__req_common.skc_num` (14, a probe load), for `BPF_TCP_LISTEN` (10) it
/// assigns `bpf_skc_to_tcp_sock`, stores `skc_num` (14) into
/// `listen_tp_sport` and runs `test_syncookie_helper`, and otherwise assigns
/// the socket itself; every path releases the reference. The helper, for a
/// SYN (bit 9 of the 2 bytes at 12) with `doff * 4` 40 and 40 bytes before
/// `data_end`, stores the cookie and the MSS `bpf_tcp_gen_syncookie(tp,
/// iphdr, iphdr_size, th, 40)` answers, and for an ACK in cookie mode stores
/// `bpf_ntohl(th->ack_seq) - 1` (8) where `bpf_tcp_check_syncookie(tp,
/// iphdr, iphdr_size, th, sizeof(*th))` answers 0 and above.
/// `prog_tests/btf_skc_cls_ingress.c` states `ASSERT_OK_PTR(skel,
/// "test_btf_skc_cls_ingress__open_and_load")` on
/// `test_btf_skc_cls_ingress__open_and_load()`: the kernel loads the
/// program.
const _: () = {
    const ENOENT: i64 = 2;

    #[repr(C)]
    struct Bss {
        srv_sa6: [u8; 28],
        srv_sa4: [u8; 16],
        listen_tp_sport: u16,
        req_sk_sport: u16,
        recv_cookie: u32,
        gen_cookie: u32,
        mss: u32,
        linum: u32,
    }

    #[inline(always)]
    fn log(bss: &mut Bss, line: u32) {
        if bss.linum == 0 {
            bss.linum = line;
        }
    }

    #[inline(always)]
    fn probe16<T>(pointer: *const T, off: usize) -> u64 {
        let mut half = 0_u16;
        bpf_probe_read_kernel(
            (&raw mut half).cast(),
            2,
            field_of(pointer, off),
        );
        u64::from(half)
    }

    #[inline(always)]
    fn test_syncookie_helper(
        iphdr: *const u8,
        iphdr_size: u32,
        th: *const u8,
        tp: *const u8,
        data_end: *const u8,
        bss: &mut Bss,
    ) {
        if (load16(th, 12) >> 9) & 1 != 0 {
            if ((load16(th, 12) >> 4) & 0xf) * 4 != 40 {
                log(bss, 34);
                return;
            }
            if th.wrapping_add(40) > data_end {
                log(bss, 39);
                return;
            }
            let mss_cookie = bpf_tcp_gen_syncookie(
                tp.cast(),
                iphdr,
                u64::from(iphdr_size),
                th,
                40,
            )
            .cast_signed();
            if mss_cookie < 0 {
                if mss_cookie != -ENOENT {
                    log(bss, 47);
                }
            } else {
                bss.gen_cookie = low32(mss_cookie.cast_unsigned());
                bss.mss = low32((mss_cookie >> 32).cast_unsigned());
            }
        } else if bss.gen_cookie != 0 {
            let ret = low32(
                bpf_tcp_check_syncookie(
                    tp.cast(),
                    iphdr,
                    u64::from(iphdr_size),
                    th,
                    20,
                )
                .cast_signed()
                .cast_unsigned(),
            )
            .cast_signed();
            if ret < 0 {
                if i64::from(ret) != -ENOENT {
                    log(bss, 59);
                }
            } else {
                bss.recv_cookie =
                    low32(load32(th, 8)).swap_bytes().wrapping_sub(1);
            }
        }
    }

    #[inline(always)]
    fn handle_ip_tcp(
        eth: *const u8,
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        data_end: *const u8,
        bss: &mut Bss,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let tuple;
        let tuple_len: u32;
        let iphdr;
        let iphdr_size: u32;
        let th;
        let h_proto = load16(eth, 12);
        if h_proto == u64::from(0x0800_u16.to_be()) {
            let ip4h = eth.wrapping_add(14);
            if ip4h.wrapping_add(20) > data_end {
                return 0;
            }
            if load8(ip4h, 9) != 6 {
                return 0;
            }
            th = ip4h.wrapping_add(20);
            if th.wrapping_add(20) > data_end {
                return 0;
            }
            if load16(th, 2) != load16(bss.srv_sa4.as_ptr(), 2) {
                return 0;
            }
            tuple_len = 12;
            tuple = ip4h.wrapping_add(12);
            iphdr = ip4h;
            iphdr_size = 20;
        } else if h_proto == u64::from(0x86DD_u16.to_be()) {
            let ip6h = eth.wrapping_add(14);
            if ip6h.wrapping_add(40) > data_end {
                return 0;
            }
            if load8(ip6h, 6) != 6 {
                return 0;
            }
            th = ip6h.wrapping_add(40);
            if th.wrapping_add(20) > data_end {
                return 0;
            }
            if load16(th, 2) != load16(bss.srv_sa6.as_ptr(), 2) {
                return 0;
            }
            tuple_len = 36;
            tuple = ip6h.wrapping_add(8);
            iphdr = ip6h;
            iphdr_size = 40;
        } else {
            return 0;
        }
        if tuple.wrapping_add(offset(u64::from(tuple_len))) > data_end {
            log(bss, 119);
            return 0;
        }
        let bpf_skc =
            bpf_skc_lookup_tcp(skb, tuple, u64::from(tuple_len), u64::MAX, 0);
        if bpf_skc.is_null() {
            log(bss, 126);
            return 0;
        }
        'release: {
            if load32(bpf_skc.cast(), 72) == 12 {
                let req_sk = bpf_skc_to_tcp_request_sock(bpf_skc);
                if req_sk.is_null() {
                    log(bss, 135);
                    break 'release;
                }
                if bpf_sk_assign(skb, req_sk.cast(), 0).cast_signed() != 0 {
                    log(bss, 140);
                    break 'release;
                }
                bss.req_sk_sport = low16(probe16(
                    req_sk.cast::<kernel::SockCommon>(),
                    field!(SockCommon, skc_num),
                ));
                bpf_sk_release(req_sk.cast());
                return 0;
            } else if load32(bpf_skc.cast(), 72) == 10 {
                let tp = bpf_skc_to_tcp_sock(bpf_skc);
                if tp.is_null() {
                    log(bss, 153);
                    break 'release;
                }
                if bpf_sk_assign(skb, tp.cast(), 0).cast_signed() != 0 {
                    log(bss, 158);
                    break 'release;
                }
                bss.listen_tp_sport = low16(probe16(
                    tp.cast::<kernel::SockCommon>(),
                    field!(SockCommon, skc_num),
                ));
                test_syncookie_helper(iphdr, iphdr_size, th, tp, data_end, bss);
                bpf_sk_release(tp.cast());
                return 0;
            }
            if bpf_sk_assign(skb, bpf_skc, 0).cast_signed() != 0 {
                log(bss, 170);
            }
        }
        bpf_sk_release(bpf_skc);
        0
    }

    #[inline(never)]
    fn cls_ingress(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        bss: &mut Bss,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let eth = range.start;
        if eth.wrapping_add(14) > data_end {
            return 0;
        }
        let h_proto = load16(eth, 12);
        if h_proto != u64::from(0x0800_u16.to_be())
            && h_proto != u64::from(0x86DD_u16.to_be())
        {
            return 0;
        }
        u64::from(
            handle_ip_tcp(eth, context.cast(), data_end, bss).cast_unsigned(),
        )
    }

    pending!(cls_ingress => [LinuxSafe, XDP]);
};

/// `progs/bpf_flow.c:143` to `:404`, the `flow_dissector` programs
/// `_dissect` and `flow_dissector_0` to `flow_dissector_5` (the `PROG(IP)`,
/// `PROG(IPV6)`, `PROG(IPV6OP)`, `PROG(IPV6FR)`, `PROG(MPLS)` and
/// `PROG(VLAN)` the tail calls of `jmp_table` reach), with the
/// `__always_inline` `export_flow_keys` (which stores the 56 bytes of
/// `flow_keys` under the key `sport << 16 | dport` of the hash map
/// `last_dissection` and returns `ret`), `ip6_flowlabel`,
/// `bpf_flow_dissect_get_header` (which answers null where `thoff` passes
/// `USHRT_MAX - hdr_size`, the packet at `data + thoff` where `hdr_size`
/// bytes stand before `data_end`, and otherwise the frame buffer that
/// `bpf_skb_load_bytes(skb, thoff, buffer, hdr_size)` fills, null where the
/// load fails), `parse_eth_proto` (a tail call per EtherType, `BPF_DROP` (2)
/// past it), `parse_ip_proto` and `parse_ipv6_proto`, over `struct
/// bpf_flow_keys` (`nhoff` 0, `thoff` 2, `addr_proto` 4, `is_frag` 6,
/// `is_first_frag` 7, `is_encap` 8, `ip_proto` 9, `n_proto` 10, `sport` 12,
/// `dport` 14, `ipv4_src` 16 and `ipv4_dst` 20 or `ipv6_src` 16 and
/// `ipv6_dst` 32, `flags` 48, `flow_label` 52): `_dissect` returns
/// `BPF_FLOW_DISSECTOR_CONTINUE` (129) for IPv4 from `127.0.0.127` with
/// `ihl` 5; the programs parse the IPv4, IPv6, IPv6 option, IPv6 fragment,
/// MPLS and VLAN headers into `flow_keys`, stepping `thoff` and `nhoff`, and
/// return `BPF_OK` (0) or `BPF_DROP`. `prog_tests/flow_dissector.c` states
/// `ASSERT_OK_PTR(skel, "open/load skeleton")` on `bpf_flow__open_and_load()`
/// (and `prog_tests/flow_dissector_classification.c` loads the same object):
/// the kernel loads the seven programs.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 6, 0);
    static LAST_DISSECTION: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 56, 1024, 0);

    const BPF_OK: i32 = 0;
    const BPF_DROP: i32 = 2;

    struct Skb<'a> {
        skb: *const SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
        packet: &'a [u8],
        keys: *mut BpfFlowKeys,
        jmp_table: *const u8,
        last_dissection: *const u8,
    }

    #[inline(always)]
    fn ip6_flowlabel(hdr: *const u8) -> u64 {
        load32(hdr, 0) & u64::from(0x000FFFFF_u32.to_be())
    }

    impl Skb<'_> {
        #[inline(always)]
        fn k(&mut self) -> *mut u8 {
            self.keys.cast::<u8>()
        }

        #[inline(always)]
        fn add_thoff(&mut self, add: u64) {
            let k = self.k();
            store16(
                k,
                2,
                u64::from(low16(load16(k, 2)).wrapping_add(low16(add))),
            );
        }

        #[inline(always)]
        fn add_nhoff(&mut self, add: u64) {
            let k = self.k();
            store16(
                k,
                0,
                u64::from(low16(load16(k, 0)).wrapping_add(low16(add))),
            );
        }

        #[inline(always)]
        fn export_flow_keys(&mut self, ret: i32) -> i32 {
            let k = self.k();
            let key: u32 = (low32(load16(k, 12)) << 16) | low32(load16(k, 14));
            // SAFETY: the kernel points `flow_keys` at the 56 bytes of the
            // keys of the dissection, which the copy reads.
            let val: [u8; 56] = unsafe { self.keys.cast::<[u8; 56]>().read() };
            bpf_map_update_elem(
                self.last_dissection.cast(),
                (&raw const key).cast(),
                val.as_ptr(),
                0,
            );
            ret
        }

        #[inline(always)]
        fn get_header(&mut self, hdr_size: u16, buffer: *mut u8) -> *const u8 {
            let range = self.packet.as_ptr_range();
            let data_end = range.end;
            let data = range.start;
            let thoff = low16(load16(self.k(), 2));
            if i32::from(thoff) > 65535 - i32::from(hdr_size) {
                return ptr::null();
            }
            let hdr = data.wrapping_add(usize::from(thoff));
            if hdr.wrapping_add(usize::from(hdr_size)) <= data_end {
                return hdr;
            }
            if bpf_skb_load_bytes(
                self.skb.cast(),
                u64::from(u32::from(thoff)),
                buffer,
                u64::from(u32::from(hdr_size)),
            )
            .cast_signed()
                != 0
            {
                return ptr::null();
            }
            buffer
        }

        #[inline(always)]
        fn parse_eth_proto(&mut self, proto: u64) -> i32 {
            if proto == u64::from(0x0800_u16.to_be()) {
                bpf_tail_call(self.skb.cast(), self.jmp_table.cast(), 0);
            } else if proto == u64::from(0x86DD_u16.to_be()) {
                bpf_tail_call(self.skb.cast(), self.jmp_table.cast(), 1);
            } else if proto == u64::from(0x8848_u16.to_be())
                || proto == u64::from(0x8847_u16.to_be())
            {
                bpf_tail_call(self.skb.cast(), self.jmp_table.cast(), 4);
            } else if proto == u64::from(0x8100_u16.to_be())
                || proto == u64::from(0x88A8_u16.to_be())
            {
                bpf_tail_call(self.skb.cast(), self.jmp_table.cast(), 5);
            } else {
                return self.export_flow_keys(BPF_DROP);
            }
            self.export_flow_keys(BPF_DROP)
        }

        #[inline(always)]
        fn parse_ip_proto(&mut self, proto: u8) -> i32 {
            let data_end = self.packet.as_ptr_range().end;
            let mut icmp_buffer = [0_u8; 8];
            let mut gre_buffer = [0_u8; 4];
            let mut eth_buffer = [0_u8; 14];
            let mut tcp_buffer = [0_u8; 20];
            let mut udp_buffer = [0_u8; 8];
            match proto {
                1 => {
                    let icmp = self.get_header(8, icmp_buffer.as_mut_ptr());
                    if icmp.is_null() {
                        return self.export_flow_keys(BPF_DROP);
                    }
                    self.export_flow_keys(BPF_OK)
                }
                4 => {
                    store8(self.k(), 8, 1);
                    if load32(self.k(), 48) & 4 != 0 {
                        return self.export_flow_keys(BPF_OK);
                    }
                    self.parse_eth_proto(u64::from(0x0800_u16.to_be()))
                }
                41 => {
                    store8(self.k(), 8, 1);
                    if load32(self.k(), 48) & 4 != 0 {
                        return self.export_flow_keys(BPF_OK);
                    }
                    self.parse_eth_proto(u64::from(0x86DD_u16.to_be()))
                }
                47 => {
                    let gre = self.get_header(4, gre_buffer.as_mut_ptr());
                    if gre.is_null() {
                        return self.export_flow_keys(BPF_DROP);
                    }
                    if load16(gre, 0) & u64::from(0x0007_u16.to_be()) != 0 {
                        return self.export_flow_keys(BPF_OK);
                    }
                    self.add_thoff(4);
                    if load16(gre, 0) & u64::from(0x8000_u16.to_be()) != 0 {
                        self.add_thoff(4);
                    }
                    if load16(gre, 0) & u64::from(0x2000_u16.to_be()) != 0 {
                        self.add_thoff(4);
                    }
                    if load16(gre, 0) & u64::from(0x1000_u16.to_be()) != 0 {
                        self.add_thoff(4);
                    }
                    store8(self.k(), 8, 1);
                    if load32(self.k(), 48) & 4 != 0 {
                        return self.export_flow_keys(BPF_OK);
                    }
                    if load16(gre, 2) == u64::from(0x6558_u16.to_be()) {
                        let eth = self.get_header(14, eth_buffer.as_mut_ptr());
                        if eth.is_null() {
                            return self.export_flow_keys(BPF_DROP);
                        }
                        self.add_thoff(14);
                        self.parse_eth_proto(load16(eth, 12))
                    } else {
                        self.parse_eth_proto(load16(gre, 2))
                    }
                }
                6 => {
                    let tcp = self.get_header(20, tcp_buffer.as_mut_ptr());
                    if tcp.is_null() {
                        return self.export_flow_keys(BPF_DROP);
                    }
                    let doff = load8(tcp, 12) >> 4;
                    if doff < 5 {
                        return self.export_flow_keys(BPF_DROP);
                    }
                    if tcp.wrapping_add(offset(doff << 2)) > data_end {
                        return self.export_flow_keys(BPF_DROP);
                    }
                    store16(self.k(), 12, load16(tcp, 0));
                    store16(self.k(), 14, load16(tcp, 2));
                    self.export_flow_keys(BPF_OK)
                }
                17 | 136 => {
                    let udp = self.get_header(8, udp_buffer.as_mut_ptr());
                    if udp.is_null() {
                        return self.export_flow_keys(BPF_DROP);
                    }
                    store16(self.k(), 12, load16(udp, 0));
                    store16(self.k(), 14, load16(udp, 2));
                    self.export_flow_keys(BPF_OK)
                }
                _ => self.export_flow_keys(BPF_DROP),
            }
        }

        #[inline(always)]
        fn parse_ipv6_proto(&mut self, nexthdr: u8) -> i32 {
            match nexthdr {
                0 | 60 => {
                    bpf_tail_call(self.skb.cast(), self.jmp_table.cast(), 2);
                }
                44 => {
                    bpf_tail_call(self.skb.cast(), self.jmp_table.cast(), 3);
                }
                _ => return self.parse_ip_proto(nexthdr),
            }
            self.export_flow_keys(BPF_DROP)
        }
    }

    #[inline(always)]
    fn ret(value: i32) -> u64 {
        u64::from(value.cast_unsigned())
    }

    #[inline(never)]
    fn _dissect(
        skb: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
        packet: &[u8],
    ) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let last_dissection = &raw const LAST_DISSECTION;
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut s = Skb {
            skb: skb.cast(),
            packet,
            keys: kernel_pointer::<BpfFlowKeys>(load64(skb, 144)).cast_mut(),
            jmp_table: jmp_table.cast(),
            last_dissection: last_dissection.cast(),
        };
        if load16(s.k(), 10) == u64::from(0x0800_u16.to_be()) {
            let mut iph_buffer = [0_u8; 20];
            let iph = s.get_header(20, iph_buffer.as_mut_ptr());
            if !iph.is_null()
                && load8(iph, 0) & 0xf == 5
                && load32(iph, 12) == u64::from(0x7f00007f_u32.to_be())
            {
                return 129;
            }
        }
        let n_proto = load16(s.k(), 10);
        ret(s.parse_eth_proto(n_proto))
    }

    #[inline(never)]
    fn flow_dissector_0(
        skb: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let jmp_table = &raw const JMP_TABLE;
        let last_dissection = &raw const LAST_DISSECTION;
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let mut s = Skb {
            skb: skb.cast(),
            packet,
            keys: kernel_pointer::<BpfFlowKeys>(load64(skb, 144)).cast_mut(),
            jmp_table: jmp_table.cast(),
            last_dissection: last_dissection.cast(),
        };
        let mut iph_buffer = [0_u8; 20];
        let mut done = false;
        let iph = s.get_header(20, iph_buffer.as_mut_ptr());
        if iph.is_null() {
            return ret(s.export_flow_keys(BPF_DROP));
        }
        if load8(iph, 0) & 0xf < 5 {
            return ret(s.export_flow_keys(BPF_DROP));
        }
        store16(s.k(), 4, 0x0800);
        store32(s.k(), 16, load32(iph, 12));
        store32(s.k(), 20, load32(iph, 16));
        store8(s.k(), 9, load8(iph, 9));
        s.add_thoff((load8(iph, 0) & 0xf) << 2);
        if data.wrapping_add(offset(load16(s.k(), 2))) > data_end {
            return ret(s.export_flow_keys(BPF_DROP));
        }
        if load16(iph, 6) & u64::from((0x2000_u16 | 0x1FFF).to_be()) != 0 {
            store8(s.k(), 6, 1);
            if load16(iph, 6) & u64::from(0x1FFF_u16.to_be()) != 0 {
                done = true;
            } else {
                store8(s.k(), 7, 1);
                if load32(s.k(), 48) & 1 == 0 {
                    done = true;
                }
            }
        }
        if done {
            return ret(s.export_flow_keys(BPF_OK));
        }
        ret(s.parse_ip_proto(low8(load8(iph, 9))))
    }

    #[inline(never)]
    fn flow_dissector_1(
        skb: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let jmp_table = &raw const JMP_TABLE;
        let last_dissection = &raw const LAST_DISSECTION;
        let mut s = Skb {
            skb: skb.cast(),
            packet,
            keys: kernel_pointer::<BpfFlowKeys>(load64(skb, 144)).cast_mut(),
            jmp_table: jmp_table.cast(),
            last_dissection: last_dissection.cast(),
        };
        let mut ip6h_buffer = [0_u8; 40];
        let ip6h = s.get_header(40, ip6h_buffer.as_mut_ptr());
        if ip6h.is_null() {
            return ret(s.export_flow_keys(BPF_DROP));
        }
        store16(s.k(), 4, 0x86DD);
        for i in 0..4_isize {
            store64(s.k(), 16 + 8 * i, load64(ip6h, 8 + 8 * i));
        }
        s.add_thoff(40);
        store8(s.k(), 9, load8(ip6h, 6));
        store32(s.k(), 52, ip6_flowlabel(ip6h));
        if load32(s.k(), 52) != 0 && load32(s.k(), 48) & 2 != 0 {
            return ret(s.export_flow_keys(BPF_OK));
        }
        ret(s.parse_ipv6_proto(low8(load8(ip6h, 6))))
    }

    #[inline(never)]
    fn flow_dissector_2(
        skb: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let jmp_table = &raw const JMP_TABLE;
        let last_dissection = &raw const LAST_DISSECTION;
        let mut s = Skb {
            skb: skb.cast(),
            packet,
            keys: kernel_pointer::<BpfFlowKeys>(load64(skb, 144)).cast_mut(),
            jmp_table: jmp_table.cast(),
            last_dissection: last_dissection.cast(),
        };
        let mut ip6h_buffer = [0_u8; 2];
        let ip6h = s.get_header(2, ip6h_buffer.as_mut_ptr());
        if ip6h.is_null() {
            return ret(s.export_flow_keys(BPF_DROP));
        }
        s.add_thoff((1 + load8(ip6h, 1)) << 3);
        store8(s.k(), 9, load8(ip6h, 0));
        ret(s.parse_ipv6_proto(low8(load8(ip6h, 0))))
    }

    #[inline(never)]
    fn flow_dissector_3(
        skb: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let jmp_table = &raw const JMP_TABLE;
        let last_dissection = &raw const LAST_DISSECTION;
        let mut s = Skb {
            skb: skb.cast(),
            packet,
            keys: kernel_pointer::<BpfFlowKeys>(load64(skb, 144)).cast_mut(),
            jmp_table: jmp_table.cast(),
            last_dissection: last_dissection.cast(),
        };
        let mut fragh_buffer = [0_u8; 8];
        let fragh = s.get_header(8, fragh_buffer.as_mut_ptr());
        if fragh.is_null() {
            return ret(s.export_flow_keys(BPF_DROP));
        }
        s.add_thoff(8);
        store8(s.k(), 6, 1);
        store8(s.k(), 9, load8(fragh, 0));
        if load16(fragh, 2) & u64::from(0xFFF8_u16.to_be()) == 0 {
            store8(s.k(), 7, 1);
            if load32(s.k(), 48) & 1 == 0 {
                return ret(s.export_flow_keys(BPF_OK));
            }
        } else {
            return ret(s.export_flow_keys(BPF_OK));
        }
        ret(s.parse_ipv6_proto(low8(load8(fragh, 0))))
    }

    #[inline(never)]
    fn flow_dissector_4(
        skb: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let jmp_table = &raw const JMP_TABLE;
        let last_dissection = &raw const LAST_DISSECTION;
        let mut s = Skb {
            skb: skb.cast(),
            packet,
            keys: kernel_pointer::<BpfFlowKeys>(load64(skb, 144)).cast_mut(),
            jmp_table: jmp_table.cast(),
            last_dissection: last_dissection.cast(),
        };
        let mut mpls_buffer = [0_u8; 4];
        let mpls = s.get_header(4, mpls_buffer.as_mut_ptr());
        if mpls.is_null() {
            return ret(s.export_flow_keys(BPF_DROP));
        }
        ret(s.export_flow_keys(BPF_OK))
    }

    #[inline(never)]
    fn flow_dissector_5(
        skb: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
        packet: &[u8],
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let jmp_table = &raw const JMP_TABLE;
        let last_dissection = &raw const LAST_DISSECTION;
        let mut s = Skb {
            skb: skb.cast(),
            packet,
            keys: kernel_pointer::<BpfFlowKeys>(load64(skb, 144)).cast_mut(),
            jmp_table: jmp_table.cast(),
            last_dissection: last_dissection.cast(),
        };
        let mut vlan_buffer = [0_u8; 4];
        if load16(s.k(), 10) == u64::from(0x88A8_u16.to_be()) {
            let vlan = s.get_header(4, vlan_buffer.as_mut_ptr());
            if vlan.is_null() {
                return ret(s.export_flow_keys(BPF_DROP));
            }
            if load16(vlan, 2) != u64::from(0x8100_u16.to_be()) {
                return ret(s.export_flow_keys(BPF_DROP));
            }
            s.add_nhoff(4);
            s.add_thoff(4);
        }
        let vlan = s.get_header(4, vlan_buffer.as_mut_ptr());
        if vlan.is_null() {
            return ret(s.export_flow_keys(BPF_DROP));
        }
        s.add_nhoff(4);
        s.add_thoff(4);
        if load16(vlan, 2) == u64::from(0x88A8_u16.to_be())
            || load16(vlan, 2) == u64::from(0x8100_u16.to_be())
        {
            return ret(s.export_flow_keys(BPF_DROP));
        }
        store16(s.k(), 10, load16(vlan, 2));
        ret(s.parse_eth_proto(load16(vlan, 2)))
    }

    pending!(
        _dissect,
        flow_dissector_0,
        flow_dissector_1,
        flow_dissector_2,
        flow_dissector_3,
        flow_dissector_4,
        flow_dissector_5,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_tcp_custom_syncookie.c:564`, `tcp_custom_syncookie` (`tc`),
/// with the `static` functions of the file and the `static inline` ones of
/// `test_tcp_custom_syncookie.h` (`get_unaligned_be16`,
/// `get_unaligned_be32`, `from64to32`, `csum_tcpudp_nofold`, `csum_fold`,
/// `csum_tcpudp_magic`, `csum_ipv6_magic`) and `test_siphash.h` (`rol64`,
/// `siphash_2u64`), over the frame `struct tcp_syncookie ctx` (`skb` 0,
/// `data` 8, `data_end` 16, `eth` 24, `ipv4` 32, `ipv6` 40, `tcp` 48,
/// `ptr32` 56, the 20-byte `struct bpf_tcp_req_attrs attrs` 64 (`rcv_tsval`
/// 0, `rcv_tsecr` 4, `mss` 8, `rcv_wscale` 10, `snd_wscale` 11, `ecn_ok` 12,
/// `wscale_ok` 13, `sack_ok` 14, `tstamp_ok` 15), `off` 84, `cookie` 88,
/// `first` 96), the `.rodata` tables `msstab4` (536, 1300, 1460, 65495) and
/// `msstab6` (1220, 1420, 8940, 65476), the `static` key `test_key_siphash`
/// (`0x0706050403020100`, `0x0f0e0d0c0b0a0908`), which the program leaves
/// unwritten and clang folds into constants, and the `.bss` globals
/// `handled_syn` and `handled_ack`: the program returns `TC_ACT_OK` (0) for
/// a packet whose Ethernet, IPv4 (`ihl` 5, `version` 4, `protocol` 6) or
/// IPv6 (`version` 6, `nexthdr` 6) and 20-byte TCP headers pass `data_end`,
/// for an RST and for a SYN-ACK; for a SYN it validates the headers
/// (`tcp_reload_headers` grows the packet by `bpf_skb_change_tail(skb,
/// data_len + 60 - doff * 4, 0)` to 60 bytes of TCP header, which ends the
/// packet pointers, reloads them from `skb->data` and checks `tcp + 60`
/// against `data_end`, and `bpf_csum_diff` sums the TCP header and the IPv4
/// header), parses the options through `bpf_loop(40, tcp_parse_option, &ctx,
/// 0)` (each step takes the option at `ctx->off` through `next`, which
/// answers null where `off` passes `MAX_PACKET_OFF - sz` or `data + sz`
/// reaches `data_end`), checks the options, computes the cookie from
/// `siphash_2u64` and `bpf_get_prandom_u32`, writes the options past the TCP
/// header, swaps the ports, addresses and MAC addresses, rewrites the
/// headers and checksums, trims the packet with `bpf_skb_change_tail(skb,
/// ptr32 - eth, 0)` and returns `bpf_redirect(skb->ifindex, 0)` (`ifindex`
/// 40), `TC_ACT_SHOT` (2) where a step fails; for an ACK it looks the tuple
/// up with `bpf_skc_lookup_tcp(skb, &tuple, tuple_size, -1, 0)`, and for a
/// listener (`state` 72, `TCP_LISTEN` 10) validates the headers, parses the
/// options, checks the cookie and calls `bpf_sk_assign_tcp_reqsk(skb, sk,
/// &ctx->attrs, sizeof(ctx->attrs))`, releasing the socket on every path.
/// The body reads the packet the first `bpf_skb_change_tail` leaves as the
/// second slice `pulled`, the frame `tuple` as zeroed bytes, of which the
/// lookup reads the `tuple_size` the program writes, and the `int` `source
/// << 16 | dest` as the signed value the C promotion gives it.
/// `prog_tests/tcp_custom_syncookie.c` states `ASSERT_OK_PTR(skel,
/// "open_and_load")` on `test_tcp_custom_syncookie__open_and_load()`: the
/// kernel loads the program.
const _: () = {
    const MSSTAB4: [u16; 4] = [536, 1300, 1460, 65495];
    const MSSTAB6: [u16; 4] = [1280 - 60, 1480 - 60, 9000 - 60, 65476];
    const TEST_KEY_SIPHASH: [u64; 2] = [0x0706050403020100, 0x0f0e0d0c0b0a0908];
    const COOKIE_MASK: u32 = (1_u32 << 8) - 1;
    const BPF_SYNCOOKIE_WSCALE_MASK: u32 = (1 << 4) - 1;
    const BPF_SYNCOOKIE_SACK: u32 = 1 << 4;
    const BPF_SYNCOOKIE_ECN: u32 = 1 << 5;

    #[repr(C)]
    struct TcpSyncookie {
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        data: *mut u8,
        data_end: *mut u8,
        eth: *mut u8,
        ipv4: *mut u8,
        ipv6: *mut u8,
        tcp: *mut u8,
        ptr32: *mut u8,
        attrs: [u8; 20],
        off: u32,
        cookie: u32,
        first: u64,
    }

    #[repr(C)]
    struct Bss {
        handled_syn: bool,
        handled_ack: bool,
    }

    #[inline(always)]
    fn rol64(word: u64, shift: u32) -> u64 {
        (word << (shift & 63)) | (word >> (shift.wrapping_neg() & 63))
    }

    #[inline(always)]
    fn sipround(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = rol64(v[1], 13);
        v[1] ^= v[0];
        v[0] = rol64(v[0], 32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = rol64(v[3], 16);
        v[3] ^= v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = rol64(v[3], 21);
        v[3] ^= v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = rol64(v[1], 17);
        v[1] ^= v[2];
        v[2] = rol64(v[2], 32);
    }

    #[inline(always)]
    fn siphash_2u64(first: u64, second: u64, key: &[u64; 2]) -> u64 {
        let mut v = [
            0x736f6d6570736575_u64,
            0x646f72616e646f6d,
            0x6c7967656e657261,
            0x7465646279746573,
        ];
        let b: u64 = 16_u64 << 56;
        v[3] ^= key[1];
        v[2] ^= key[0];
        v[1] ^= key[1];
        v[0] ^= key[0];
        v[3] ^= first;
        sipround(&mut v);
        sipround(&mut v);
        v[0] ^= first;
        v[3] ^= second;
        sipround(&mut v);
        sipround(&mut v);
        v[0] ^= second;
        v[3] ^= b;
        sipround(&mut v);
        sipround(&mut v);
        v[0] ^= b;
        v[2] ^= 0xff;
        sipround(&mut v);
        sipround(&mut v);
        sipround(&mut v);
        sipround(&mut v);
        (v[0] ^ v[1]) ^ (v[2] ^ v[3])
    }

    #[inline(always)]
    fn get_unaligned_be16(p: *const u8) -> u16 {
        low16(load16(p, 0)).swap_bytes()
    }

    #[inline(always)]
    fn get_unaligned_be32(p: *const u8) -> u32 {
        low32(load32(p, 0)).swap_bytes()
    }

    #[inline(always)]
    fn from64to32(x: u64) -> u32 {
        let x = (x & 0xffffffff).wrapping_add(x >> 32);
        let x = (x & 0xffffffff).wrapping_add(x >> 32);
        low32(x)
    }

    #[inline(always)]
    fn csum_tcpudp_nofold(
        saddr: u32,
        daddr: u32,
        len: u32,
        proto: u8,
        sum: u32,
    ) -> u32 {
        let mut s = u64::from(sum);
        s = s.wrapping_add(u64::from(saddr));
        s = s.wrapping_add(u64::from(daddr));
        s = s.wrapping_add(u64::from(u32::from(proto).wrapping_add(len) << 8));
        from64to32(s)
    }

    #[inline(always)]
    fn csum_fold(csum: u32) -> u16 {
        let mut sum = csum;
        sum = (sum & 0xffff).wrapping_add(sum >> 16);
        sum = (sum & 0xffff).wrapping_add(sum >> 16);
        low16(u64::from(!sum))
    }

    #[inline(always)]
    fn csum_tcpudp_magic(
        saddr: u32,
        daddr: u32,
        len: u32,
        proto: u8,
        sum: u32,
    ) -> u16 {
        csum_fold(csum_tcpudp_nofold(saddr, daddr, len, proto, sum))
    }

    #[inline(always)]
    fn csum_ipv6_magic(
        saddr: *const u8,
        daddr: *const u8,
        len: u32,
        proto: u8,
        csum: u32,
    ) -> u16 {
        let mut sum = csum;
        for addr in [saddr, daddr] {
            for i in 0..4_isize {
                let word = low32(load32(addr, 4 * i));
                sum = sum.wrapping_add(word);
                let carry = u32::from(sum < word);
                sum = sum.wrapping_add(carry);
            }
        }
        let ulen = len.to_be();
        sum = sum.wrapping_add(ulen);
        let carry = u32::from(sum < ulen);
        sum = sum.wrapping_add(carry);
        let uproto = u32::from(proto).to_be();
        sum = sum.wrapping_add(uproto);
        let carry = u32::from(sum < uproto);
        sum = sum.wrapping_add(carry);
        csum_fold(sum)
    }

    #[inline(always)]
    fn tcp_load_headers(ctx: &mut TcpSyncookie, packet: &[u8]) -> i32 {
        let range = packet.as_ptr_range();
        ctx.data = range.start.cast_mut();
        ctx.data_end = range.end.cast_mut();
        ctx.eth = range.start.cast_mut();
        if ctx.eth.wrapping_add(14) > ctx.data_end {
            return -1;
        }
        match low16(load16(ctx.eth, 12)).swap_bytes() {
            0x0800 => {
                ctx.ipv4 = ctx.eth.wrapping_add(14);
                if ctx.ipv4.wrapping_add(20) > ctx.data_end {
                    return -1;
                }
                if load8(ctx.ipv4, 0) & 0xf != 20 / 4 {
                    return -1;
                }
                if load8(ctx.ipv4, 0) >> 4 != 4 {
                    return -1;
                }
                if load8(ctx.ipv4, 9) != 6 {
                    return -1;
                }
                ctx.tcp = ctx.ipv4.wrapping_add(20);
            }
            0x86DD => {
                ctx.ipv6 = ctx.eth.wrapping_add(14);
                if ctx.ipv6.wrapping_add(40) > ctx.data_end {
                    return -1;
                }
                if load8(ctx.ipv6, 0) >> 4 != 6 {
                    return -1;
                }
                if load8(ctx.ipv6, 6) != 6 {
                    return -1;
                }
                ctx.tcp = ctx.ipv6.wrapping_add(40);
            }
            _ => return -1,
        }
        if ctx.tcp.wrapping_add(20) > ctx.data_end {
            return -1;
        }
        0
    }

    #[inline(always)]
    fn doff(tcp: *const u8) -> u64 {
        load8(tcp, 12) >> 4
    }

    #[inline(always)]
    fn tcp_reload_headers(
        ctx: &mut TcpSyncookie,
        packet: &[u8],
        pulled: &mut [u8],
    ) -> i32 {
        let range = packet.as_ptr_range();
        let data_len: u64 =
            address(range.end).wrapping_sub(address(range.start));
        if doff(ctx.tcp) < 20 / 4 {
            return -1;
        }
        if bpf_skb_change_tail(
            ctx.skb.cast(),
            u64::from(low32(
                data_len.wrapping_add(60).wrapping_sub(doff(ctx.tcp) * 4),
            )),
            0,
        )
        .cast_signed()
            != 0
        {
            return -1;
        }
        let range = pulled.as_mut_ptr_range();
        ctx.data = range.start;
        ctx.data_end = range.end;
        ctx.eth = range.start;
        if !ctx.ipv4.is_null() {
            ctx.ipv4 = ctx.eth.wrapping_add(14);
            ctx.ipv6 = ptr::null_mut();
            ctx.tcp = ctx.ipv4.wrapping_add(20);
        } else {
            ctx.ipv4 = ptr::null_mut();
            ctx.ipv6 = ctx.eth.wrapping_add(14);
            ctx.tcp = ctx.ipv6.wrapping_add(40);
        }
        if ctx.tcp.wrapping_add(60) > ctx.data_end {
            return -1;
        }
        0
    }

    #[inline(always)]
    fn tcp_v4_csum(ctx: &TcpSyncookie, csum: u32) -> u16 {
        csum_tcpudp_magic(
            low32(load32(ctx.ipv4, 12)),
            low32(load32(ctx.ipv4, 16)),
            low32(doff(ctx.tcp) * 4),
            6,
            csum,
        )
    }

    #[inline(always)]
    fn tcp_v6_csum(ctx: &TcpSyncookie, csum: u32) -> u16 {
        csum_ipv6_magic(
            ctx.ipv6.wrapping_add(8),
            ctx.ipv6.wrapping_add(24),
            low32(doff(ctx.tcp) * 4),
            6,
            csum,
        )
    }

    #[inline(always)]
    fn tcp_validate_header(
        ctx: &mut TcpSyncookie,
        packet: &[u8],
        pulled: &mut [u8],
    ) -> i32 {
        if tcp_reload_headers(ctx, packet, pulled) != 0 {
            return -1;
        }
        let csum = bpf_csum_diff(
            ptr::null(),
            0,
            ctx.tcp,
            u64::from(low32(doff(ctx.tcp) * 4)),
            0,
        )
        .cast_signed();
        if csum < 0 {
            return -1;
        }
        if !ctx.ipv4.is_null() {
            let csum = bpf_csum_diff(
                ptr::null(),
                0,
                ctx.ipv4,
                u64::from(low32((load8(ctx.ipv4, 0) & 0xf) * 4)),
                0,
            )
            .cast_signed();
            if csum < 0 {
                return -1;
            }
            if csum_fold(low32(csum.cast_unsigned())) != 0 {
                return -1;
            }
        }
        0
    }

    #[inline(always)]
    fn next(ctx: &mut TcpSyncookie, sz: u32) -> *mut u8 {
        let off = u64::from(ctx.off);
        if off > u64::from(0xffff_u32.wrapping_sub(sz)) {
            return ptr::null_mut();
        }
        let data = ctx.data.wrapping_add(offset(off));
        if data.wrapping_add(offset(u64::from(sz))) >= ctx.data_end {
            return ptr::null_mut();
        }
        ctx.off = ctx.off.wrapping_add(sz);
        data
    }

    #[inline(always)]
    fn syn(tcp: *const u8) -> bool {
        (load8(tcp, 13) >> 1) & 1 != 0
    }

    extern "C" fn tcp_parse_option(_index: u64, context: *mut u8) -> i64 {
        // SAFETY: `context` names the `struct tcp_syncookie` of the main
        // program, which `bpf_loop` hands to every step.
        let ctx = unsafe { &mut *context.cast::<TcpSyncookie>() };
        let off = ctx.off;
        let opcode = next(ctx, 1);
        if opcode.is_null() {
            return 1;
        }
        if load8(opcode, 0) == 0 {
            return 1;
        }
        if load8(opcode, 0) == 1 {
            return 0;
        }
        let opsize = next(ctx, 1);
        if opsize.is_null() {
            return 1;
        }
        if load8(opsize, 0) < 2 {
            return 1;
        }
        let attrs = ctx.attrs.as_mut_ptr();
        match load8(opcode, 0) {
            2 => {
                let mss = next(ctx, 2);
                if load8(opsize, 0) == 4 && syn(ctx.tcp) && !mss.is_null() {
                    store16(attrs, 8, u64::from(get_unaligned_be16(mss)));
                }
            }
            3 => {
                let wscale = next(ctx, 1);
                if load8(opsize, 0) == 3 && syn(ctx.tcp) && !wscale.is_null() {
                    store8(attrs, 13, 1);
                    store8(attrs, 11, load8(wscale, 0));
                }
            }
            8 => {
                let tsval = next(ctx, 4);
                let tsecr = next(ctx, 4);
                if load8(opsize, 0) == 10
                    && !tsval.is_null()
                    && !tsecr.is_null()
                {
                    store32(attrs, 0, u64::from(get_unaligned_be32(tsval)));
                    store32(attrs, 4, u64::from(get_unaligned_be32(tsecr)));
                    if syn(ctx.tcp) && load32(attrs, 4) != 0 {
                        store8(attrs, 15, 0);
                    } else {
                        store8(attrs, 15, 1);
                    }
                }
            }
            4 => {
                if load8(opsize, 0) == 2 && syn(ctx.tcp) {
                    store8(attrs, 14, 1);
                }
            }
            _ => {}
        }
        ctx.off = off.wrapping_add(low32(load8(opsize, 0)));
        0
    }

    #[inline(always)]
    fn tcp_parse_options(ctx: &mut TcpSyncookie) {
        ctx.off = low32(
            address(ctx.tcp.wrapping_add(20)).wrapping_sub(address(ctx.data)),
        );
        bpf_loop(40, tcp_parse_option, ptr::from_mut(ctx).cast(), 0);
    }

    #[inline(always)]
    fn tcp_validate_sysctl(ctx: &TcpSyncookie) -> i32 {
        let attrs = ctx.attrs.as_ptr();
        if (!ctx.ipv4.is_null() && load16(attrs, 8) != 65495)
            || (!ctx.ipv6.is_null() && load16(attrs, 8) != 65476)
        {
            return -1;
        }
        if load8(attrs, 13) == 0
            || load8(attrs, 11) == 0
            || load8(attrs, 11) >= u64::from(BPF_SYNCOOKIE_WSCALE_MASK)
        {
            return -1;
        }
        if load8(attrs, 15) == 0 {
            return -1;
        }
        if load8(attrs, 14) == 0 {
            return -1;
        }
        if (load8(ctx.tcp, 13) >> 6) & 1 == 0
            || (load8(ctx.tcp, 13) >> 7) & 1 == 0
        {
            return -1;
        }
        0
    }

    #[inline(always)]
    fn ports(tcp: *const u8) -> u64 {
        let low = (low32(load16(tcp, 0)).cast_signed() << 16)
            | low32(load16(tcp, 2)).cast_signed();
        i64::from(low).cast_unsigned()
    }

    #[inline(always)]
    fn tcp_prepare_cookie(ctx: &mut TcpSyncookie, prandom: u32) {
        let seq = low32(load32(ctx.tcp, 4)).swap_bytes();
        let mut first: u64 = 0;
        let mut mssind: i32 = 0;
        let attrs = ctx.attrs.as_mut_ptr();
        if !ctx.ipv4.is_null() {
            mssind = 4 - 1;
            while mssind != 0 {
                if load16(attrs, 8)
                    >= u64::from(
                        MSSTAB4[offset(u64::from(mssind.cast_unsigned()))],
                    )
                {
                    break;
                }
                mssind -= 1;
            }
            store16(
                attrs,
                8,
                u64::from(MSSTAB4[offset(u64::from(mssind.cast_unsigned()))]),
            );
            first = (load32(ctx.ipv4, 12) << 32) | load32(ctx.ipv4, 16);
        } else if !ctx.ipv6.is_null() {
            mssind = 4 - 1;
            while mssind != 0 {
                if load16(attrs, 8)
                    >= u64::from(
                        MSSTAB6[offset(u64::from(mssind.cast_unsigned()))],
                    )
                {
                    break;
                }
                mssind -= 1;
            }
            store16(
                attrs,
                8,
                u64::from(MSSTAB6[offset(u64::from(mssind.cast_unsigned()))]),
            );
            first = (load8(ctx.ipv6, 8) << 32) | load32(ctx.ipv6, 24);
        }
        let second = (u64::from(seq) << 32) | ports(ctx.tcp);
        let mut hash = low32(siphash_2u64(first, second, &TEST_KEY_SIPHASH));
        if load8(attrs, 15) != 0 {
            let mut tsecr = prandom;
            tsecr &= !COOKIE_MASK;
            tsecr |= hash & COOKIE_MASK;
            store32(attrs, 4, u64::from(tsecr));
        }
        hash &= !COOKIE_MASK;
        hash |= (mssind << 6).cast_unsigned();
        if load8(attrs, 13) != 0 {
            hash |= low32(load8(attrs, 11)) & BPF_SYNCOOKIE_WSCALE_MASK;
        }
        if load8(attrs, 14) != 0 {
            hash |= BPF_SYNCOOKIE_SACK;
        }
        if load8(attrs, 15) != 0
            && (load8(ctx.tcp, 13) >> 6) & 1 != 0
            && (load8(ctx.tcp, 13) >> 7) & 1 != 0
        {
            hash |= BPF_SYNCOOKIE_ECN;
        }
        ctx.cookie = hash;
    }

    #[inline(always)]
    fn put32(ctx: &mut TcpSyncookie, value: u32) {
        store32(ctx.ptr32, 0, u64::from(value.to_be()));
        ctx.ptr32 = ctx.ptr32.wrapping_add(4);
    }

    #[inline(always)]
    fn tcp_write_options(ctx: &mut TcpSyncookie) {
        let attrs = ctx.attrs.as_ptr();
        ctx.ptr32 = ctx.tcp.wrapping_add(20);
        put32(ctx, 2 << 24 | 4 << 16 | low32(load16(attrs, 8)));
        if load8(attrs, 13) != 0 {
            put32(ctx, 1 << 24 | 3 << 16 | 3 << 8 | low32(load8(attrs, 11)));
        }
        if load8(attrs, 15) != 0 {
            if load8(attrs, 14) != 0 {
                put32(ctx, 4 << 24 | 2 << 16 | 8 << 8 | 10);
            } else {
                put32(ctx, 1 << 24 | 1 << 16 | 8 << 8 | 10);
            }
            put32(ctx, low32(load32(attrs, 4)));
            put32(ctx, low32(load32(attrs, 0)));
        } else if load8(attrs, 14) != 0 {
            put32(ctx, 1 << 24 | 1 << 16 | 4 << 8 | 2);
        }
    }

    #[inline(always)]
    fn tcp_handle_syn(
        ctx: &mut TcpSyncookie,
        packet: &[u8],
        pulled: &mut [u8],
        prandom: u32,
    ) -> i32 {
        if tcp_validate_header(ctx, packet, pulled) != 0 {
            return 2;
        }
        tcp_parse_options(ctx);
        if tcp_validate_sysctl(ctx) != 0 {
            return 2;
        }
        tcp_prepare_cookie(ctx, prandom);
        tcp_write_options(ctx);
        let tcp = ctx.tcp;
        let source = load16(tcp, 0);
        store16(tcp, 0, load16(tcp, 2));
        store16(tcp, 2, source);
        store16(tcp, 16, 0);
        store32(
            tcp,
            8,
            u64::from(
                low32(load32(tcp, 4)).swap_bytes().wrapping_add(1).to_be(),
            ),
        );
        store32(tcp, 4, u64::from(ctx.cookie.to_be()));
        let doff_new =
            (address(ctx.ptr32).wrapping_sub(address(tcp)) >> 2) & 0xf;
        store8(tcp, 12, (load8(tcp, 12) & 0x0f) | (doff_new << 4));
        store8(tcp, 13, load8(tcp, 13) | 1 << 4);
        if load8(ctx.attrs.as_ptr(), 15) == 0
            || (load8(tcp, 13) >> 6) & 1 == 0
            || (load8(tcp, 13) >> 7) & 1 == 0
        {
            store8(tcp, 13, load8(tcp, 13) & !(1 << 6));
        }
        store8(tcp, 13, load8(tcp, 13) & !(1 << 7));
        let csum = bpf_csum_diff(
            ptr::null(),
            0,
            tcp,
            u64::from(low32(doff(tcp) * 4)),
            0,
        )
        .cast_signed();
        if csum < 0 {
            return 2;
        }
        if !ctx.ipv4.is_null() {
            let ipv4 = ctx.ipv4;
            let saddr = load32(ipv4, 12);
            store32(ipv4, 12, load32(ipv4, 16));
            store32(ipv4, 16, saddr);
            store16(
                tcp,
                16,
                u64::from(tcp_v4_csum(ctx, low32(csum.cast_unsigned()))),
            );
            store16(ipv4, 10, 0);
            store8(ipv4, 1, 0);
            store16(
                ipv4,
                2,
                u64::from(
                    low16(address(ctx.ptr32).wrapping_sub(address(ipv4)))
                        .to_be(),
                ),
            );
            store16(ipv4, 4, 0);
            store8(ipv4, 8, 64);
            let csum = bpf_csum_diff(ptr::null(), 0, ipv4, 20, 0).cast_signed();
            if csum < 0 {
                return 2;
            }
            store16(
                ipv4,
                10,
                u64::from(csum_fold(low32(csum.cast_unsigned()))),
            );
        } else if !ctx.ipv6.is_null() {
            let ipv6 = ctx.ipv6;
            for i in 0..2_isize {
                let saddr = load64(ipv6, 8 + 8 * i);
                store64(ipv6, 8 + 8 * i, load64(ipv6, 24 + 8 * i));
                store64(ipv6, 24 + 8 * i, saddr);
            }
            store16(
                tcp,
                16,
                u64::from(tcp_v6_csum(ctx, low32(csum.cast_unsigned()))),
            );
            store32(ipv6, 0, u64::from(0x60000000_u32.to_be()));
            store16(
                ipv6,
                4,
                u64::from(
                    low16(address(ctx.ptr32).wrapping_sub(address(tcp)))
                        .to_be(),
                ),
            );
            store8(ipv6, 7, 64);
        }
        let eth = ctx.eth;
        let mut tmp = [0_u8; 6];
        for i in 0..6_isize {
            store8(tmp.as_mut_ptr(), i, load8(eth, 6 + i));
        }
        for i in 0..6_isize {
            store8(eth, 6 + i, load8(eth, i));
        }
        for i in 0..6_isize {
            store8(eth, i, load8(tmp.as_ptr(), i));
        }
        if bpf_skb_change_tail(
            ctx.skb.cast(),
            u64::from(low32(address(ctx.ptr32).wrapping_sub(address(eth)))),
            0,
        )
        .cast_signed()
            != 0
        {
            return 2;
        }
        low32(bpf_redirect(
            u64::from(low32(load32(ctx.skb.cast(), 40))),
            0,
        ))
        .cast_signed()
    }

    #[inline(always)]
    fn tcp_validate_cookie(ctx: &mut TcpSyncookie) -> i32 {
        let cookie = low32(load32(ctx.tcp, 8)).swap_bytes().wrapping_sub(1);
        let seq = low32(load32(ctx.tcp, 4)).swap_bytes().wrapping_sub(1);
        let mut first: u64 = 0;
        if !ctx.ipv4.is_null() {
            first = (load32(ctx.ipv4, 12) << 32) | load32(ctx.ipv4, 16);
        } else if !ctx.ipv6.is_null() {
            first = (load8(ctx.ipv6, 8) << 32) | load32(ctx.ipv6, 24);
        }
        let second = (u64::from(seq) << 32) | ports(ctx.tcp);
        let mut hash = low32(siphash_2u64(first, second, &TEST_KEY_SIPHASH));
        let attrs = ctx.attrs.as_mut_ptr();
        if load8(attrs, 15) != 0 {
            hash = hash.wrapping_sub(low32(load32(attrs, 4)) & COOKIE_MASK);
        } else {
            hash &= !COOKIE_MASK;
        }
        hash = hash.wrapping_sub(cookie & !COOKIE_MASK);
        if hash != 0 {
            return -1;
        }
        let mssind = ((cookie & (3 << 6)) >> 6).cast_signed();
        if !ctx.ipv4.is_null() {
            store16(
                attrs,
                8,
                u64::from(MSSTAB4[offset(u64::from(mssind.cast_unsigned()))]),
            );
        } else {
            store16(
                attrs,
                8,
                u64::from(MSSTAB6[offset(u64::from(mssind.cast_unsigned()))]),
            );
        }
        store8(attrs, 11, u64::from(cookie & BPF_SYNCOOKIE_WSCALE_MASK));
        store8(attrs, 10, load8(attrs, 11));
        store8(
            attrs,
            13,
            u64::from(load8(attrs, 11) == u64::from(BPF_SYNCOOKIE_WSCALE_MASK)),
        );
        store8(attrs, 14, u64::from(cookie & BPF_SYNCOOKIE_SACK));
        store8(attrs, 12, u64::from(cookie & BPF_SYNCOOKIE_ECN));
        0
    }

    #[inline(always)]
    fn tcp_handle_ack(
        ctx: &mut TcpSyncookie,
        packet: &[u8],
        pulled: &mut [u8],
    ) -> i32 {
        let mut tuple = [0_u8; 36];
        let t = tuple.as_mut_ptr();
        let mut ret: i32 = 0;
        let tuple_size: u32;
        if !ctx.ipv4.is_null() {
            store32(t, 0, load32(ctx.ipv4, 12));
            store32(t, 4, load32(ctx.ipv4, 16));
            store16(t, 8, load16(ctx.tcp, 0));
            store16(t, 10, load16(ctx.tcp, 2));
            tuple_size = 12;
        } else if !ctx.ipv6.is_null() {
            for i in 0..4_isize {
                store32(t, 4 * i, load32(ctx.ipv6, 8 + 4 * i));
                store32(t, 16 + 4 * i, load32(ctx.ipv6, 24 + 4 * i));
            }
            store16(t, 32, load16(ctx.tcp, 0));
            store16(t, 34, load16(ctx.tcp, 2));
            tuple_size = 36;
        } else {
            return ret;
        }
        let skc = bpf_skc_lookup_tcp(
            ctx.skb.cast(),
            tuple.as_ptr(),
            u64::from(tuple_size),
            (-1_i64).cast_unsigned(),
            0,
        );
        if skc.is_null() {
            return ret;
        }
        'release: {
            if load32(skc.cast(), 72) != 10 {
                break 'release;
            }
            'err: {
                let sk = bpf_skc_to_tcp_sock(skc);
                if sk.is_null() {
                    break 'err;
                }
                if tcp_validate_header(ctx, packet, pulled) != 0 {
                    break 'err;
                }
                tcp_parse_options(ctx);
                if tcp_validate_cookie(ctx) != 0 {
                    break 'err;
                }
                ret = low32(bpf_sk_assign_tcp_reqsk(
                    ctx.skb.cast(),
                    sk,
                    ctx.attrs.as_mut_ptr(),
                    20,
                ))
                .cast_signed();
                if ret < 0 {
                    break 'err;
                }
                break 'release;
            }
            ret = 2;
        }
        bpf_sk_release(skc);
        ret
    }

    #[inline(never)]
    fn tcp_custom_syncookie(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        pulled: &mut [u8],
        bss: &mut Bss,
        prandom: u32,
    ) -> u64 {
        let mut ctx = TcpSyncookie {
            skb: ptr::from_ref(context),
            data: ptr::null_mut(),
            data_end: ptr::null_mut(),
            eth: ptr::null_mut(),
            ipv4: ptr::null_mut(),
            ipv6: ptr::null_mut(),
            tcp: ptr::null_mut(),
            ptr32: ptr::null_mut(),
            attrs: [0; 20],
            off: 0,
            cookie: 0,
            first: 0,
        };
        if tcp_load_headers(&mut ctx, packet) != 0 {
            return 0;
        }
        if (load8(ctx.tcp, 13) >> 2) & 1 != 0 {
            return 0;
        }
        let ret = if syn(ctx.tcp) {
            if (load8(ctx.tcp, 13) >> 4) & 1 != 0 {
                return 0;
            }
            bss.handled_syn = true;
            tcp_handle_syn(&mut ctx, packet, pulled, prandom)
        } else {
            bss.handled_ack = true;
            tcp_handle_ack(&mut ctx, packet, pulled)
        };
        u64::from(ret.cast_unsigned())
    }

    pending!(tcp_custom_syncookie => [LinuxSafe, XDP]);
};

/// `progs/xdp_lb_bench.c:592`, `xdp_lb_bench` (`xdp`), with the `__noinline`
/// static `process_packet`, the `static inline` and `__always_inline`
/// functions of the file (`rol32`, `__jhash_nwords`, `jhash_2words`,
/// `jhash2_4words` with the `__jhash_mix` and `__jhash_final` macros,
/// `ipv4_csum`, `encap_v4`, `encap_v6`, `update_stats`, `count_action`,
/// `is_under_flood`, `connection_table_lookup`, `get_packet_dst`,
/// `update_vip_lru_miss_stats`, `strip_encap`, `randomize_src`), the
/// `LB_INLINE` functions of `xdp_lb_bench_common.h`
/// (`create_encap_ipv4_src`, `create_encap_ipv6_src`) and the
/// `BENCH_BPF_LOOP` macro and `bench_record_sample` of
/// `progs/bench_bpf_timing.bpf.h`, over the maps `vip_map` (key `struct
/// vip_definition`: `vipv6` 0, `port` 16, `proto` 18, 20 bytes; value
/// `struct vip_meta`: `flags` 0, `vip_num` 4), the `BPF_MAP_TYPE_LRU_HASH`
/// maps of the array of maps `lru_mapping` (key `struct flow_key`: `srcv6`
/// 0, `dstv6` 16, `port16` 32, `proto` 36, 40 bytes; value `struct
/// real_pos_lru`: `pos` 0, `atime` 8), `ch_rings` (`__u32`), `reals`
/// (`struct real_definition`: `dst` 0, `dstv6` 4, `flags` 20, 24 bytes),
/// the per-CPU arrays `stats` and `reals_stats` (`struct lb_stats`: `v1` 0,
/// `v2` 8), `ctl_array` (`struct ctl_value`: `mac` 0), `vip_miss_stats` and
/// the per-CPU `lru_miss_stats`, and the `.bss` globals `flow_mask`,
/// `cold_lru`, `batch_gen`, `timing_samples` (`[256][4096]` of `__u64`),
/// `timing_idx` (`[256]` of `__u32`), `batch_iters` and `timing_enabled`:
/// the program copies the Ethernet header, picks a random source state
/// where `flow_mask` holds a mask and perturbs the source address for
/// `cold_lru`, then runs `process_packet` `batch_iters` times under
/// `can_loop` (undoing each `XDP_TX` through `strip_encap`, which strips the
/// outer header with `bpf_xdp_adjust_head(xdp, hdr_sz)` and restores the
/// saved Ethernet header) and once more, returning that last answer.
/// `process_packet` parses the IPv4 or IPv6 and the TCP or UDP header,
/// looks the VIP up, counts the packet, picks the real server from the
/// connection table of `lru_mapping[bpf_get_smp_processor_id()]` or the
/// consistent hash ring, updates the statistics and encapsulates the packet
/// in an IPv4 or IPv6 header (`bpf_xdp_adjust_head(xdp, -20)` or `-40`,
/// after which it reloads `data` and `data_end` and checks the old and new
/// Ethernet headers and the new IP header against `data_end`), answering
/// `XDP_TX` (3), `XDP_PASS` (2) or `XDP_DROP` (1). The body reads the
/// packet every `bpf_xdp_adjust_head` leaves as the second slice `pulled`,
/// the lookup of `lru_mapping` as the inner map pointer it answers, and
/// `bpf_ktime_get_ns` and `bpf_get_smp_processor_id` as calls of their
/// foreign declarations, the program calling them inside the loop.
/// `benchs/bench_xdp_lb.c` ends with `exit(1)` where
/// `xdp_lb_bench__load(skel)` answers an error and runs the program past
/// it: the kernel loads the program.
const _: () = {
    static VIP_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 20, 8, 64, 0);
    static LRU_MAPPING: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 256, 0)
            .inner(&LRU_MAPPING_INNER);
    static LRU_MAPPING_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_HASH, 40, 16, 100000, 0);
    static CH_RINGS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1048592, 0);
    static REALS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 24, 512, 0);
    static STATS: BpfMap = BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 16, 22, 0);
    static REALS_STATS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 16, 512, 0);
    static CTL_ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);
    static VIP_MISS_STATS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 20, 1, 0);
    static LRU_MISS_STATS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 4, 512, 0);

    const F_IPV6: u32 = 1 << 0;
    const F_LRU_BYPASS: u32 = 1 << 1;
    const CH_RING_SIZE: u32 = 65537;
    const MAX_VIPS: u32 = 16;
    const ONE_SEC: u64 = 1000000000;
    const MAX_CONN_RATE: u64 = 100000000;
    const LRU_UDP_TIMEOUT: u64 = 30000000000;
    const PCKT_FRAGMENTED: u16 = 0x3FFF;
    const KNUTH_HASH_MULT: u32 = 2654435761;
    const IPIP_V4_PREFIX: u32 = 4268;
    const STATS_LRU: u32 = MAX_VIPS;
    const STATS_XDP_TX: u32 = MAX_VIPS + 1;
    const STATS_XDP_PASS: u32 = MAX_VIPS + 2;
    const STATS_XDP_DROP: u32 = MAX_VIPS + 3;
    const STATS_NEW_CONN: u32 = MAX_VIPS + 4;
    const STATS_LRU_MISS: u32 = MAX_VIPS + 5;
    const JHASH_INITVAL: u32 = 0xdeadbeef;
    const BENCH_NR_SAMPLES: u32 = 4096;
    const BENCH_CPU_MASK: u32 = 256 - 1;
    const XDP_DROP: i32 = 1;
    const XDP_PASS: i32 = 2;
    const XDP_TX: i32 = 3;

    #[repr(C)]
    struct Bss {
        flow_mask: u32,
        cold_lru: u32,
        batch_gen: u32,
        timing_samples: [[u64; 4096]; 256],
        timing_idx: [u32; 256],
        batch_iters: u32,
        timing_enabled: u32,
    }

    #[inline(always)]
    fn rol32(word: u32, shift: u32) -> u32 {
        word.wrapping_shl(shift) | (word >> (shift.wrapping_neg() & 31))
    }

    #[inline(always)]
    fn jhash_mix(a: &mut u32, b: &mut u32, c: &mut u32) {
        *a = a.wrapping_sub(*c);
        *a ^= rol32(*c, 4);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= rol32(*a, 6);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= rol32(*b, 8);
        *b = b.wrapping_add(*a);
        *a = a.wrapping_sub(*c);
        *a ^= rol32(*c, 16);
        *c = c.wrapping_add(*b);
        *b = b.wrapping_sub(*a);
        *b ^= rol32(*a, 19);
        *a = a.wrapping_add(*c);
        *c = c.wrapping_sub(*b);
        *c ^= rol32(*b, 4);
        *b = b.wrapping_add(*a);
    }

    #[inline(always)]
    fn jhash_final(a: &mut u32, b: &mut u32, c: &mut u32) {
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 14));
        *a ^= *c;
        *a = a.wrapping_sub(rol32(*c, 11));
        *b ^= *a;
        *b = b.wrapping_sub(rol32(*a, 25));
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 16));
        *a ^= *c;
        *a = a.wrapping_sub(rol32(*c, 4));
        *b ^= *a;
        *b = b.wrapping_sub(rol32(*a, 14));
        *c ^= *b;
        *c = c.wrapping_sub(rol32(*b, 24));
    }

    #[inline(always)]
    fn jhash_nwords(a: u32, b: u32, c: u32, initval: u32) -> u32 {
        let mut a = a.wrapping_add(initval);
        let mut b = b.wrapping_add(initval);
        let mut c = c.wrapping_add(initval);
        jhash_final(&mut a, &mut b, &mut c);
        c
    }

    #[inline(always)]
    fn jhash_2words(a: u32, b: u32, initval: u32) -> u32 {
        jhash_nwords(
            a,
            b,
            0,
            initval.wrapping_add(JHASH_INITVAL).wrapping_add(2 << 2),
        )
    }

    #[inline(always)]
    fn jhash2_4words(k: *const u8, initval: u32) -> u32 {
        let init = JHASH_INITVAL.wrapping_add(4 << 2).wrapping_add(initval);
        let mut a = init.wrapping_add(low32(load32(k, 0)));
        let mut b = init.wrapping_add(low32(load32(k, 4)));
        let mut c = init.wrapping_add(low32(load32(k, 8)));
        jhash_mix(&mut a, &mut b, &mut c);
        a = a.wrapping_add(low32(load32(k, 12)));
        jhash_final(&mut a, &mut b, &mut c);
        c
    }

    #[inline(always)]
    fn ipv4_csum(iph: *mut u8) {
        let mut csum: u32 = 0;
        for i in 0..10_isize {
            csum = csum.wrapping_add(low32(load16(iph, 2 * i)));
        }
        csum = (csum & 0xffff).wrapping_add(csum >> 16);
        csum = (csum & 0xffff).wrapping_add(csum >> 16);
        store16(iph, 10, u64::from(!csum));
    }

    #[inline(always)]
    fn create_encap_ipv4_src(port: u16, src: u32) -> u32 {
        let mut ip_suffix = u32::from(port.to_be());
        ip_suffix <<= 16;
        ip_suffix ^= src;
        (0xFFFF0000 & ip_suffix) | IPIP_V4_PREFIX
    }

    #[inline(always)]
    fn create_encap_ipv6_src(port: u16, src: u32, saddr: &mut [u32; 4]) {
        saddr[0] = 1;
        saddr[1] = 0;
        saddr[2] = 0;
        saddr[3] = src ^ u32::from(port);
    }

    #[inline(always)]
    fn encap_v4(
        xdp: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        pulled: &mut [u8],
        saddr: u32,
        daddr: u32,
        payload_len: u16,
        dst_mac: *const u8,
    ) -> i32 {
        let xdp = xdp.cast::<u8>();
        if bpf_xdp_adjust_head(xdp, (-20_i64).cast_unsigned()).cast_signed()
            != 0
        {
            return -1;
        }
        let range = pulled.as_mut_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let new_eth = data;
        let iph = data.wrapping_add(14);
        let old_eth = data.wrapping_add(20);
        if new_eth.wrapping_add(14) > data_end
            || old_eth.wrapping_add(14) > data_end
            || iph.wrapping_add(20) > data_end
        {
            return -1;
        }
        for i in 0..6_isize {
            store8(new_eth, 6 + i, load8(old_eth, i));
        }
        for i in 0..6_isize {
            store8(new_eth, i, load8(dst_mac, i));
        }
        store16(new_eth, 12, u64::from(0x0800_u16.to_be()));
        for i in 0..5_isize {
            store32(iph, 4 * i, 0);
        }
        store8(iph, 0, (load8(iph, 0) & 0x0f) | (4 << 4));
        store8(iph, 0, (load8(iph, 0) & 0xf0) | (20 >> 2));
        store8(iph, 9, 4);
        store16(iph, 2, u64::from(payload_len.wrapping_add(20).to_be()));
        store8(iph, 8, 64);
        store32(iph, 12, u64::from(saddr));
        store32(iph, 16, u64::from(daddr));
        ipv4_csum(iph);
        0
    }

    #[inline(always)]
    fn encap_v6(
        xdp: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        pulled: &mut [u8],
        saddr: &[u32; 4],
        daddr: *const u8,
        nexthdr: u8,
        payload_len: u16,
        dst_mac: *const u8,
    ) -> i32 {
        let xdp = xdp.cast::<u8>();
        if bpf_xdp_adjust_head(xdp, (-40_i64).cast_unsigned()).cast_signed()
            != 0
        {
            return -1;
        }
        let range = pulled.as_mut_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let new_eth = data;
        let ip6h = data.wrapping_add(14);
        let old_eth = data.wrapping_add(40);
        if new_eth.wrapping_add(14) > data_end
            || old_eth.wrapping_add(14) > data_end
            || ip6h.wrapping_add(40) > data_end
        {
            return -1;
        }
        for i in 0..6_isize {
            store8(new_eth, 6 + i, load8(old_eth, i));
        }
        for i in 0..6_isize {
            store8(new_eth, i, load8(dst_mac, i));
        }
        store16(new_eth, 12, u64::from(0x86DD_u16.to_be()));
        for i in 0..5_isize {
            store64(ip6h, 8 * i, 0);
        }
        store8(ip6h, 0, (load8(ip6h, 0) & 0x0f) | (6 << 4));
        store8(ip6h, 6, u64::from(nexthdr));
        store16(ip6h, 4, u64::from(payload_len.to_be()));
        store8(ip6h, 7, 64);
        for i in 0..4_isize {
            store32(ip6h, 8 + 4 * i, u64::from(saddr[i.cast_unsigned()]));
        }
        for i in 0..4_isize {
            store32(ip6h, 24 + 4 * i, load32(daddr, 4 * i));
        }
        0
    }

    #[inline(always)]
    fn update_stats(map: *const BpfMap, key: u32, bytes: u16) {
        let st = bpf_map_lookup_elem(map, (&raw const key).cast());
        if !st.is_null() {
            store64(st, 0, load64(st, 0).wrapping_add(1));
            store64(st, 8, load64(st, 8).wrapping_add(u64::from(bytes)));
        }
    }

    #[inline(always)]
    fn count_action(action: i32) {
        let key: u32 = if action == XDP_TX {
            STATS_XDP_TX
        } else if action == XDP_PASS {
            STATS_XDP_PASS
        } else {
            STATS_XDP_DROP
        };
        let st = bpf_map_lookup_elem(&raw const STATS, (&raw const key).cast());
        if !st.is_null() {
            store64(st, 0, load64(st, 0).wrapping_add(1));
        }
    }

    #[inline(always)]
    fn is_under_flood() -> bool {
        let key: u32 = STATS_NEW_CONN;
        let conn_st =
            bpf_map_lookup_elem(&raw const STATS, (&raw const key).cast());
        if conn_st.is_null() {
            return true;
        }
        let cur_time = bpf_ktime_get_ns();
        if cur_time.wrapping_sub(load64(conn_st, 8)) > ONE_SEC {
            store64(conn_st, 0, 1);
            store64(conn_st, 8, cur_time);
        } else {
            store64(conn_st, 0, load64(conn_st, 0).wrapping_add(1));
            if load64(conn_st, 0) > MAX_CONN_RATE {
                return true;
            }
        }
        false
    }

    #[inline(always)]
    fn connection_table_lookup(
        lru_map: *const BpfMap,
        flow: *const u8,
        out_pos: &mut u32,
    ) -> *mut u8 {
        let dst_lru = bpf_map_lookup_elem(lru_map.cast(), flow);
        if dst_lru.is_null() {
            return ptr::null_mut();
        }
        if load8(flow, 36) == 17 {
            let cur_time = bpf_ktime_get_ns();
            if cur_time.wrapping_sub(load64(dst_lru, 8)) > LRU_UDP_TIMEOUT {
                return ptr::null_mut();
            }
            store64(dst_lru, 8, cur_time);
        }
        let key = low32(load32(dst_lru, 0));
        *out_pos = key;
        bpf_map_lookup_elem(&raw const REALS, (&raw const key).cast())
    }

    #[inline(always)]
    fn get_packet_dst(
        real: &mut *mut u8,
        flow: *mut u8,
        vip_info: *const u8,
        is_v6: bool,
        lru_map: *const BpfMap,
        is_rst: bool,
        out_pos: &mut u32,
    ) -> bool {
        let under_flood = is_under_flood();
        let hash = if is_v6 {
            let src_hash = jhash2_4words(flow, MAX_VIPS);
            jhash_2words(src_hash, low32(load32(flow, 32)), CH_RING_SIZE)
        } else {
            jhash_2words(
                low32(load32(flow, 0)),
                low32(load32(flow, 32)),
                CH_RING_SIZE,
            )
        };
        let ch_key = CH_RING_SIZE
            .wrapping_mul(low32(load32(vip_info, 4)))
            .wrapping_add(hash % CH_RING_SIZE);
        let ch_val = bpf_map_lookup_elem(
            &raw const CH_RINGS,
            (&raw const ch_key).cast(),
        );
        if ch_val.is_null() {
            return false;
        }
        let real_pos = low32(load32(ch_val, 0));
        *real =
            bpf_map_lookup_elem(&raw const REALS, (&raw const real_pos).cast());
        if real.is_null() {
            return false;
        }
        if low32(load32(vip_info, 0)) & F_LRU_BYPASS == 0
            && !under_flood
            && !is_rst
        {
            let mut new_lru = [0_u8; 16];
            store32(new_lru.as_mut_ptr(), 0, u64::from(real_pos));
            if load8(flow, 36) == 17 {
                store64(new_lru.as_mut_ptr(), 8, bpf_ktime_get_ns());
            }
            bpf_map_update_elem(lru_map.cast(), flow, new_lru.as_ptr(), 0);
        }
        *out_pos = real_pos;
        true
    }

    #[inline(always)]
    fn update_vip_lru_miss_stats(vip: *const u8, is_v6: bool, real_idx: u32) {
        let key: u32 = 0;
        let miss_vip = bpf_map_lookup_elem(
            &raw const VIP_MISS_STATS,
            (&raw const key).cast(),
        );
        if miss_vip.is_null() {
            return;
        }
        if is_v6 {
            if load32(miss_vip, 0) != load32(vip, 0)
                || load32(miss_vip, 4) != load32(vip, 4)
                || load32(miss_vip, 8) != load32(vip, 8)
                || load32(miss_vip, 12) != load32(vip, 12)
            {
                return;
            }
        } else if load32(miss_vip, 0) != load32(vip, 0) {
            return;
        }
        if load16(miss_vip, 16) != load16(vip, 16)
            || load8(miss_vip, 18) != load8(vip, 18)
        {
            return;
        }
        let cnt = bpf_map_lookup_elem(
            &raw const LRU_MISS_STATS,
            (&raw const real_idx).cast(),
        );
        if !cnt.is_null() {
            store32(cnt, 0, u64::from(low32(load32(cnt, 0)).wrapping_add(1)));
        }
    }

    #[inline(never)]
    fn process_packet(
        xdp: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        pulled: &mut [u8],
    ) -> i32 {
        let xdp = xdp.cast::<u8>();
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let eth = data;
        let mut dst: *mut u8 = ptr::null_mut();
        let mut vip_def = [0_u8; 20];
        let mut flow = [0_u8; 40];
        let mut tnl_src = [0_u32; 4];
        let payload_len: u16;
        let mut real_pos: u32 = 0;
        let proto: u8;
        let mut action = XDP_DROP;
        let is_v6;
        let mut is_syn = false;
        let mut is_rst = false;
        let l4;
        'out: {
            if eth.wrapping_add(14) > data_end {
                break 'out;
            }
            if load16(eth, 12) == u64::from(0x86DD_u16.to_be()) {
                is_v6 = true;
            } else if load16(eth, 12) == u64::from(0x0800_u16.to_be()) {
                is_v6 = false;
            } else {
                action = XDP_PASS;
                break 'out;
            }
            let f = flow.as_mut_ptr();
            let v = vip_def.as_mut_ptr();
            if is_v6 {
                let ip6h = eth.wrapping_add(14);
                if ip6h.wrapping_add(40) > data_end {
                    break 'out;
                }
                if load8(ip6h, 6) == 44 {
                    break 'out;
                }
                payload_len =
                    40_u16.wrapping_add(low16(load16(ip6h, 4)).swap_bytes());
                proto = low8(load8(ip6h, 6));
                for i in 0..4_isize {
                    store32(f, 4 * i, load32(ip6h, 8 + 4 * i));
                    store32(f, 16 + 4 * i, load32(ip6h, 24 + 4 * i));
                    store32(v, 4 * i, load32(ip6h, 24 + 4 * i));
                }
                l4 = ip6h.wrapping_add(40);
            } else {
                let iph = eth.wrapping_add(14);
                if iph.wrapping_add(20) > data_end {
                    break 'out;
                }
                if load8(iph, 0) & 0xf != 5 {
                    break 'out;
                }
                if load16(iph, 6) & u64::from(PCKT_FRAGMENTED.to_be()) != 0 {
                    break 'out;
                }
                payload_len = low16(load16(iph, 2)).swap_bytes();
                proto = low8(load8(iph, 9));
                store32(f, 0, load32(iph, 12));
                store32(f, 16, load32(iph, 16));
                store32(v, 0, load32(iph, 16));
                l4 = iph.wrapping_add(20);
            }
            if proto != 6 && proto != 17 {
                action = XDP_PASS;
                break 'out;
            }
            let uh = l4;
            if uh.wrapping_add(8) > data_end {
                break 'out;
            }
            store16(f, 32, load16(uh, 0));
            store16(f, 34, load16(uh, 2));
            if proto == 6 {
                let th = l4;
                if th.wrapping_add(20) > data_end {
                    break 'out;
                }
                is_syn = (load8(th, 13) >> 1) & 1 != 0;
                is_rst = (load8(th, 13) >> 2) & 1 != 0;
            }
            store8(f, 36, u64::from(proto));
            store16(v, 16, load16(f, 34));
            store8(v, 18, u64::from(proto));
            let vip_info = bpf_map_lookup_elem(&raw const VIP_MAP, v);
            if vip_info.is_null() {
                action = XDP_PASS;
                break 'out;
            }
            let mut key: u32 = STATS_LRU;
            let data_stats =
                bpf_map_lookup_elem(&raw const STATS, (&raw const key).cast());
            if data_stats.is_null() {
                break 'out;
            }
            store64(data_stats, 0, load64(data_stats, 0).wrapping_add(1));
            let cpu_num = low32(bpf_get_smp_processor_id());
            let lru_map = bpf_map_lookup_elem(
                &raw const LRU_MAPPING,
                (&raw const cpu_num).cast(),
            );
            if lru_map.is_null() {
                break 'out;
            }
            if low32(load32(vip_info, 0)) & F_LRU_BYPASS == 0 && !is_syn {
                dst = connection_table_lookup(lru_map.cast(), f, &mut real_pos);
            }
            if dst.is_null() {
                if load8(f, 36) == 6 {
                    key = STATS_LRU_MISS;
                    let miss_st = bpf_map_lookup_elem(
                        &raw const STATS,
                        (&raw const key).cast(),
                    );
                    if !miss_st.is_null() {
                        store64(miss_st, 0, load64(miss_st, 0).wrapping_add(1));
                    }
                }
                if !get_packet_dst(
                    &mut dst,
                    f,
                    vip_info,
                    is_v6,
                    lru_map.cast(),
                    is_rst,
                    &mut real_pos,
                ) {
                    break 'out;
                }
                update_vip_lru_miss_stats(v, is_v6, real_pos);
                store64(data_stats, 8, load64(data_stats, 8).wrapping_add(1));
            }
            key = 0;
            let cval = bpf_map_lookup_elem(
                &raw const CTL_ARRAY,
                (&raw const key).cast(),
            );
            if cval.is_null() {
                break 'out;
            }
            update_stats(
                &raw const STATS,
                low32(load32(vip_info, 4)),
                payload_len,
            );
            update_stats(&raw const REALS_STATS, real_pos, payload_len);
            let port0 = low16(load16(f, 32));
            if is_v6 {
                create_encap_ipv6_src(port0, low32(load32(f, 0)), &mut tnl_src);
                if encap_v6(
                    xdp.cast(),
                    pulled,
                    &tnl_src,
                    dst.wrapping_add(4),
                    41,
                    payload_len,
                    cval,
                ) != 0
                {
                    break 'out;
                }
            } else if low32(load8(dst, 20)) & F_IPV6 != 0 {
                create_encap_ipv6_src(port0, low32(load32(f, 0)), &mut tnl_src);
                if encap_v6(
                    xdp.cast(),
                    pulled,
                    &tnl_src,
                    dst.wrapping_add(4),
                    4,
                    payload_len,
                    cval,
                ) != 0
                {
                    break 'out;
                }
            } else if encap_v4(
                xdp.cast(),
                pulled,
                create_encap_ipv4_src(port0, low32(load32(f, 0))),
                low32(load32(dst, 0)),
                payload_len,
                cval,
            ) != 0
            {
                break 'out;
            }
            action = XDP_TX;
        }
        count_action(action);
        action
    }

    #[inline(always)]
    fn strip_encap(
        xdp: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        pulled: &mut [u8],
        saved_eth: &[u8; 14],
    ) -> i32 {
        let xdp = xdp.cast::<u8>();
        let range = pulled.as_mut_ptr_range();
        let eth = range.start;
        if eth.wrapping_add(14) > range.end {
            return -1;
        }
        let hdr_sz: i32 = if load16(eth, 12) == u64::from(0x86DD_u16.to_be()) {
            40
        } else {
            20
        };
        if bpf_xdp_adjust_head(xdp, i64::from(hdr_sz).cast_unsigned())
            .cast_signed()
            != 0
        {
            return -1;
        }
        let range = pulled.as_mut_ptr_range();
        let eth = range.start;
        if eth.wrapping_add(14) > range.end {
            return -1;
        }
        for i in 0..14_isize {
            store8(eth, i, load8(saved_eth.as_ptr(), i));
        }
        0
    }

    #[inline(always)]
    fn randomize_src(
        pulled: &mut [u8],
        saddr_off: i32,
        rand_state: &mut u32,
        bss: &Bss,
    ) {
        let range = pulled.as_mut_ptr_range();
        let saddr = range
            .start
            .wrapping_add(offset(i64::from(saddr_off).cast_unsigned()));
        *rand_state ^= *rand_state << 13;
        *rand_state ^= *rand_state >> 17;
        *rand_state ^= *rand_state << 5;
        if saddr.wrapping_add(4) <= range.end {
            store32(saddr, 0, u64::from(*rand_state & bss.flow_mask));
        }
    }

    #[inline(always)]
    fn bench_record_sample(bss: &mut Bss, elapsed_ns: u64) {
        if bss.timing_enabled == 0 {
            return;
        }
        let cpu = low32(bpf_get_smp_processor_id()) & BENCH_CPU_MASK;
        let idx = bss.timing_idx[offset(u64::from(cpu))];
        if idx >= BENCH_NR_SAMPLES {
            return;
        }
        bss.timing_samples[offset(u64::from(cpu))][offset(u64::from(idx))] =
            elapsed_ns;
        bss.timing_idx[offset(u64::from(cpu))] = idx.wrapping_add(1);
    }

    #[inline(never)]
    fn xdp_lb_bench(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
        pulled: &mut [u8],
        bss: &mut Bss,
        count: u64,
    ) -> u64 {
        let xdp = ptr::from_ref(context).cast::<u8>();
        let mut count = count;
        let range = packet.as_mut_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let eth = data;
        let mut saved_eth = [0_u8; 14];
        let mut rand_state: u32 = 0;
        let mut batch_hash: u32 = 0;
        if eth.wrapping_add(14) > data_end {
            return u64::from(XDP_DROP.cast_unsigned());
        }
        for i in 0..14_isize {
            store8(saved_eth.as_mut_ptr(), i, load8(eth, i));
        }
        let is_v6 =
            load16(saved_eth.as_ptr(), 12) == u64::from(0x86DD_u16.to_be());
        let saddr_off: i32 = 14 + if is_v6 { 8 } else { 12 };
        if bss.flow_mask != 0 {
            rand_state = low32(bpf_get_prandom_u32()) | 1;
        }
        if bss.cold_lru != 0 {
            let saddr =
                data.wrapping_add(offset(i64::from(saddr_off).cast_unsigned()));
            bss.batch_gen = bss.batch_gen.wrapping_add(1);
            batch_hash = bss
                .batch_gen
                .wrapping_add(low32(bpf_get_smp_processor_id()))
                .wrapping_mul(KNUTH_HASH_MULT);
            if saddr.wrapping_add(4) <= data_end {
                store32(saddr, 0, load32(saddr, 0) ^ u64::from(batch_hash));
            }
        }
        let bench_start = bpf_ktime_get_ns();
        let mut bench_i: u32 = 0;
        while bench_i < bss.batch_iters && !may_goto(&mut count) {
            let bench_result = process_packet(xdp.cast(), packet, pulled);
            if bench_result == XDP_TX {
                if strip_encap(xdp.cast(), pulled, &saved_eth) != 0 {
                    return u64::from(XDP_DROP.cast_unsigned());
                }
                if rand_state != 0 {
                    randomize_src(pulled, saddr_off, &mut rand_state, bss);
                }
            }
            if bss.cold_lru != 0 {
                let range = pulled.as_mut_ptr_range();
                let sa = range
                    .start
                    .wrapping_add(offset(i64::from(saddr_off).cast_unsigned()));
                if sa.wrapping_add(4) <= range.end {
                    store32(sa, 0, load32(sa, 0) ^ u64::from(batch_hash));
                }
            }
            bench_i = bench_i.wrapping_add(1);
        }
        bench_record_sample(bss, bpf_ktime_get_ns().wrapping_sub(bench_start));
        let bench_result = process_packet(xdp.cast(), packet, pulled);
        u64::from(bench_result.cast_unsigned())
    }

    pending!(xdp_lb_bench => [LinuxSafe, XDP]);
};

/// `tools/testing/selftests/net/lib/xdp_dummy.bpf.c:7` to `:17`:
/// `xdp_dummy_prog` (`xdp`) and `xdp_dummy_prog_frags` (`xdp.frags`), which
/// return `XDP_PASS` (2). `veth.sh`, `udpgro_fwd.sh` and the other scripts of
/// `tools/testing/selftests/net` attach them through `ip link set ... xdp
/// object xdp_dummy.bpf.o section xdp`, and `drivers/net/xdp.py`, `hds.py`
/// and `gro.py` through `ip link set ... xdp obj`, each failing the run where
/// the load fails: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn xdp_dummy_prog(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        2
    }

    #[inline(never)]
    fn xdp_dummy_prog_frags(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        2
    }

    holds!(xdp_dummy_prog, xdp_dummy_prog_frags => [LinuxSafe, XDP]);
};

/// `tools/testing/selftests/drivers/net/hw/nk_forward.bpf.c:18` to `:47` and
/// `nk_primary_rx_redirect.bpf.c:12` to `:37`: `tc_redirect_peer`, a
/// `tc/ingress` program that returns `TC_ACT_OK` (0) unless `skb->protocol`
/// (16 of `struct __sk_buff`) holds `bpf_htons(ETH_P_IPV6)`, the Ethernet
/// header (14 bytes) and the IPv6 header (40 bytes) fit before `data_end`,
/// and the first 8 bytes of `ip6h->daddr` (24 of `struct ipv6hdr`) equal the
/// first 8 bytes of the volatile `.bss` `ipv6_prefix`, and then returns
/// `bpf_redirect_peer(netkit_ifindex, 0)`; and `nk_primary_rx_redirect`,
/// which returns `TC_ACT_OK` unless both headers fit, `eth->h_proto` (12)
/// holds `bpf_htons(ETH_P_IPV6)` and `ip6h->nexthdr` (6) differs from
/// `IPPROTO_ICMPV6` (58), and then returns `bpf_redirect_neigh(phys_ifindex,
/// NULL, 0, 0)`. `drivers/net/lib/py/env.py` attaches them through `tc
/// filter add ... bpf obj ... sec tc/ingress`, raising where the load fails:
/// the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn tc_redirect_peer(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        netkit_ifindex: &u32,
        ipv6_prefix: &[u8; 16],
    ) -> u64 {
        let range = packet.as_ptr_range();
        let data = range.start;
        let peer_addr = ipv6_prefix.as_ptr();
        if load32(ptr::from_ref(context).cast::<u8>(), 16)
            != u64::from(0x86DD_u16.to_be())
        {
            return 0;
        }
        if data.wrapping_add(14) > range.end {
            return 0;
        }
        let ip6h = data.wrapping_add(14);
        if ip6h.wrapping_add(40) > range.end {
            return 0;
        }
        if !(load32(ip6h, 24) == load32(peer_addr, 0)
            && load32(ip6h, 28) == load32(peer_addr, 4))
        {
            return 0;
        }
        bpf_redirect_peer(u64::from(*netkit_ifindex), 0)
    }

    #[inline(never)]
    fn nk_primary_rx_redirect(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        phys_ifindex: &u32,
    ) -> u64 {
        let range = packet.as_ptr_range();
        let data = range.start;
        if data.wrapping_add(14) > range.end {
            return 0;
        }
        if load16(data, 12) != u64::from(0x86DD_u16.to_be()) {
            return 0;
        }
        let ip6h = data.wrapping_add(14);
        if ip6h.wrapping_add(40) > range.end {
            return 0;
        }
        if load8(ip6h, 6) == 58 {
            return 0;
        }
        bpf_redirect_neigh(u64::from(*phys_ifindex), ptr::null(), 0, 0)
    }

    pending!(tc_redirect_peer, nk_primary_rx_redirect => [LinuxSafe, XDP]);
};

/// `tools/testing/selftests/net/lib/xdp_metadata.bpf.c:14` to `:161`,
/// `xdp_rss_hash`: an `xdp` program over the `BPF_MAP_TYPE_ARRAY`s
/// `map_xdp_setup` (5 `__s32` values; `XDP_PORT` 1, `XDP_PROTO` 4) and
/// `map_rss` (4 `__u32` values; `RSS_KEY_HASH` 0 to `RSS_KEY_ERR_CNT` 3)
/// that returns `XDP_PASS` (2) unless the Ethernet header and an IPv4 (20
/// bytes, `protocol` 9) or IPv6 (40 bytes, `nexthdr` 6) header fit, takes
/// the L4 protocol and the L4 pointer past the header, returns `XDP_PASS`
/// where the configured protocol differs or where the configured port
/// differs from `get_dest_port` (the `dest` 2 of a UDP header of 8 bytes or
/// of a TCP header of 20 bytes that fits, 0 otherwise, in network order),
/// calls `bpf_xdp_metadata_rx_hash(ctx, &hash, &rss_type)`, adds 1 to the
/// error count where it answers below 0, and otherwise stores the hash and
/// the type and adds 1 to the packet count, each count through
/// `__sync_fetch_and_add` past its null check. `drivers/net/hw/xdp_metadata.py`
/// loads it bound to a device that implements the kfunc through `bpftool prog
/// loadall ... xdpmeta_dev`, skipping a device that declines it, and attaches
/// it through `ip link set ... xdpdrv pinned`, raising where that fails: the
/// kernel loads the program.
const _: () = {
    static MAP_XDP_SETUP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 5, 0);
    static MAP_RSS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 4, 0);

    #[inline(always)]
    fn get_dest_port(l4: *const u8, data_end: *const u8, protocol: u8) -> u16 {
        if protocol == 17 {
            if l4.wrapping_add(8) > data_end {
                return 0;
            }
            return low16(load16(l4, 2));
        } else if protocol == 6 {
            if l4.wrapping_add(20) > data_end {
                return 0;
            }
            return low16(load16(l4, 2));
        }
        0
    }

    #[inline(always)]
    fn add_count(map_rss: &'static BpfMap, key: u32) {
        let cnt = bpf_map_lookup_elem(map_rss, (&raw const key).cast());
        if !cnt.is_null() {
            // SAFETY: the atomic adds to the 4 bytes of the value past its
            // null check.
            unsafe { AtomicU32::from_ptr(cnt.cast()) }.fetch_add(1, Relaxed);
        }
    }

    #[inline(never)]
    fn xdp_rss_hash(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let map_xdp_setup = &raw const MAP_XDP_SETUP;
        let map_rss = &raw const MAP_RSS;
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let mut rss_type: u32 = 0;
        let mut l4_proto: u8 = 0;
        let mut hash: u32 = 0;
        let mut l4: *const u8 = ptr::null();
        if data.wrapping_add(14) > data_end {
            return 2;
        }
        let h_proto = load16(data, 12);
        if h_proto == u64::from(0x0800_u16.to_be()) {
            let iph = data.wrapping_add(14);
            if iph.wrapping_add(20) > data_end {
                return 2;
            }
            l4_proto = low8(load8(iph, 9));
            l4 = iph.wrapping_add(20);
        } else if h_proto == u64::from(0x86DD_u16.to_be()) {
            let ip6h = data.wrapping_add(14);
            if ip6h.wrapping_add(40) > data_end {
                return 2;
            }
            l4_proto = low8(load8(ip6h, 6));
            l4 = ip6h.wrapping_add(40);
        }
        if l4.is_null() {
            return 2;
        }
        let mut key: u32 = 4;
        let proto_cfg =
            bpf_map_lookup_elem(map_xdp_setup, (&raw const key).cast());
        if !proto_cfg.is_null()
            && load32(proto_cfg, 0) != 0
            && l4_proto != low8(load32(proto_cfg, 0))
        {
            return 2;
        }
        key = 1;
        let port_cfg =
            bpf_map_lookup_elem(map_xdp_setup, (&raw const key).cast());
        if !port_cfg.is_null() && load32(port_cfg, 0) != 0 {
            let dest = get_dest_port(l4, data_end, l4_proto);
            if dest == 0 || u16::from_be(dest) != low16(load32(port_cfg, 0)) {
                return 2;
            }
        }
        let ret = low32(bpf_xdp_metadata_rx_hash(
            context,
            &raw mut hash,
            &raw mut rss_type,
        ))
        .cast_signed();
        if ret < 0 {
            add_count(&MAP_RSS, 3);
            return 2;
        }
        key = 0;
        bpf_map_update_elem(
            map_rss,
            (&raw const key).cast(),
            (&raw const hash).cast(),
            0,
        );
        key = 1;
        let val = rss_type;
        bpf_map_update_elem(
            map_rss,
            (&raw const key).cast(),
            (&raw const val).cast(),
            0,
        );
        add_count(&MAP_RSS, 2);
        2
    }

    pending!(xdp_rss_hash => [LinuxSafe, XDP]);
};

/// `tools/testing/selftests/net/lib/xdp_native.bpf.c:42` to `:683`:
/// `xdp_prog` (`xdp`) and `xdp_prog_frags` (`xdp.frags`), each returning
/// `xdp_prog_common(ctx)` over the `BPF_MAP_TYPE_ARRAY`s `map_xdp_setup` (5
/// `__s32` values; `XDP_MODE` 0, `XDP_PORT` 1, `XDP_ADJST_OFFSET` 2,
/// `XDP_ADJST_TAG` 3) and `map_xdp_stats` (5 `__u64` counts; `STATS_RX` 0,
/// `STATS_PASS` 1, `STATS_DROP` 2, `STATS_TX` 3, `STATS_ABORT` 4), each count
/// taking `__sync_fetch_and_add` past its null check (`record_stats`).
/// `xdp_prog_common` returns `XDP_PASS` (2) where either lookup answers null
/// and otherwise dispatches on the mode with the port: `filter_udphdr` pulls
/// the Ethernet header (14 bytes) through `bpf_xdp_pull_data`, and for
/// `ETH_P_IP` or `ETH_P_IPV6` the IPv4 (20 bytes, `protocol` 9) or IPv6 (40
/// bytes, `nexthdr` 6) header and the UDP header (8 bytes, `dest` 2) past it,
/// each pull ending the packet pointers the program holds, and answers the
/// UDP header of `IPPROTO_UDP` (17) to the port, null otherwise; the pass and
/// drop modes count the packet and return `XDP_PASS` or `XDP_DROP` (1); the
/// transmit mode swaps the MAC addresses and the IPv4 (12, 16) or IPv6 (8,
/// 24) addresses and returns `XDP_TX` (3); `update_pkt` adds the offset to
/// `tot_len` (2) and the checksum (10) of IPv4 or to `payload_len` (4) of
/// IPv6 and to the UDP `len` (4), folding the checksums through
/// `bpf_csum_diff`; the tail modes clamp the offset to `1..=256`
/// (`MAX_ADJST_OFFSET`), copy that many bytes of the packet or of the tag
/// into the 256-byte `tmp_buff`, write the UDP checksum (6) and move the tail
/// through `bpf_xdp_adjust_tail`; the head modes take the sizes 16 to 256
/// from the offset, `XDP_ABORTED` (0) for any other, bound `hdr_len` to
/// `1..=255` and move the head through `bpf_xdp_adjust_head` around
/// `bpf_xdp_load_bytes` and `bpf_xdp_store_bytes`. clang keeps
/// `xdp_prog_common`, `filter_udphdr` and `update_pkt` as functions and
/// inlines the others, laying the 64-byte `hdr_buff` of
/// `xdp_adjst_head_grow_data` at `r10 - 320`, right below its 256-byte
/// `data_buff` at `r10 - 256`: the two read as one 320-byte local, and the
/// `hdr_len` bytes the copies reach stay inside it. `drivers/net/xdp.py`
/// attaches each program through `ip link set dev ... xdpdrv obj
/// xdp_native.bpf.o sec xdp` (`sec xdp.frags` for the multi-buffer tests),
/// raising where the attach fails, and every test past it reads the counts of
/// the program: the kernel loads both programs.
const _: () = {
    static MAP_XDP_SETUP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 5, 0);
    static MAP_XDP_STATS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 5, 0);

    #[inline(always)]
    fn record_stats(stat_type: u32) {
        let map_xdp_stats = &MAP_XDP_STATS;
        let count =
            bpf_map_lookup_elem(map_xdp_stats, (&raw const stat_type).cast());
        if !count.is_null() {
            // SAFETY: the atomic adds to the 8 bytes of the count past its
            // null check.
            unsafe { AtomicU64::from_ptr(count.cast()) }.fetch_add(1, Relaxed);
        }
    }

    #[inline(never)]
    fn filter_udphdr(
        context: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        port: u16,
        pulled_eth: &[u8],
        pulled: &[u8],
    ) -> *const u8 {
        let context = context.cast::<u8>();
        if low32(bpf_xdp_pull_data(context, 14)).cast_signed() != 0 {
            return ptr::null();
        }
        let packet = pulled_eth.as_ptr_range();
        let eth = packet.start;
        if eth.wrapping_add(14) > packet.end {
            return ptr::null();
        }
        let h_proto = load16(eth, 12);
        let (udph, data_end) = if h_proto == u64::from(0x0800_u16.to_be()) {
            if low32(bpf_xdp_pull_data(context, u64::from(14_u32 + 20 + 8)))
                .cast_signed()
                != 0
            {
                return ptr::null();
            }
            let packet = pulled.as_ptr_range();
            let iph = packet.start.wrapping_add(14);
            if iph.wrapping_add(20) > packet.end || load8(iph, 9) != 17 {
                return ptr::null();
            }
            (packet.start.wrapping_add(20 + 14), packet.end)
        } else if h_proto == u64::from(0x86DD_u16.to_be()) {
            if low32(bpf_xdp_pull_data(context, u64::from(14_u32 + 40 + 8)))
                .cast_signed()
                != 0
            {
                return ptr::null();
            }
            let packet = pulled.as_ptr_range();
            let ipv6h = packet.start.wrapping_add(14);
            if ipv6h.wrapping_add(40) > packet.end || load8(ipv6h, 6) != 17 {
                return ptr::null();
            }
            (packet.start.wrapping_add(40 + 14), packet.end)
        } else {
            return ptr::null();
        };
        if udph.wrapping_add(8) > data_end {
            return ptr::null();
        }
        if load16(udph, 2) != u64::from(port.to_be()) {
            return ptr::null();
        }
        record_stats(0);
        udph
    }

    #[inline(always)]
    fn xdp_mode_pass(
        context: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        port: u16,
        pulled_eth: &[u8],
        pulled: &[u8],
    ) -> i32 {
        let context = context.cast::<u8>();
        let udph = filter_udphdr(context.cast(), port, pulled_eth, pulled);
        if udph.is_null() {
            return 2;
        }
        record_stats(1);
        2
    }

    #[inline(always)]
    fn xdp_mode_drop_handler(
        context: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        port: u16,
        pulled_eth: &[u8],
        pulled: &[u8],
    ) -> i32 {
        let context = context.cast::<u8>();
        let udph = filter_udphdr(context.cast(), port, pulled_eth, pulled);
        if udph.is_null() {
            return 2;
        }
        record_stats(2);
        1
    }

    #[inline(always)]
    fn swap_machdr(data: *mut u8) {
        let tmp_mac = (load32(data, 6), load16(data, 10));
        store32(data, 6, load32(data, 0));
        store16(data, 10, load16(data, 4));
        store32(data, 0, tmp_mac.0);
        store16(data, 4, tmp_mac.1);
    }

    #[inline(always)]
    fn xdp_mode_tx_handler(
        context: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        port: u16,
        pulled_eth: &[u8],
        pulled: &mut [u8],
    ) -> i32 {
        let context = context.cast::<u8>();
        if low32(bpf_xdp_pull_data(context, 14)).cast_signed() != 0 {
            return 2;
        }
        let packet = pulled_eth.as_ptr_range();
        let eth = packet.start;
        if eth.wrapping_add(14) > packet.end {
            return 2;
        }
        let h_proto = load16(eth, 12);
        if h_proto == u64::from(0x0800_u16.to_be()) {
            if low32(bpf_xdp_pull_data(context, u64::from(14_u32 + 20 + 8)))
                .cast_signed()
                != 0
            {
                return 2;
            }
            let packet = pulled.as_mut_ptr_range();
            let data_end = packet.end;
            let data = packet.start;
            let iph = data.wrapping_add(14);
            if iph.wrapping_add(20) > data_end || load8(iph, 9) != 17 {
                return 2;
            }
            let udph = data.wrapping_add(20 + 14);
            if udph.wrapping_add(8) > data_end {
                return 2;
            }
            if load16(udph, 2) != u64::from(port.to_be()) {
                return 2;
            }
            record_stats(0);
            swap_machdr(data);
            let tmp_ip = load32(iph, 12);
            store32(iph, 12, load32(iph, 16));
            store32(iph, 16, tmp_ip);
            record_stats(3);
            return 3;
        } else if h_proto == u64::from(0x86DD_u16.to_be()) {
            if low32(bpf_xdp_pull_data(context, u64::from(14_u32 + 40 + 8)))
                .cast_signed()
                != 0
            {
                return 2;
            }
            let packet = pulled.as_mut_ptr_range();
            let data_end = packet.end;
            let data = packet.start;
            let ipv6h = data.wrapping_add(14);
            if ipv6h.wrapping_add(40) > data_end || load8(ipv6h, 6) != 17 {
                return 2;
            }
            let udph = data.wrapping_add(40 + 14);
            if udph.wrapping_add(8) > data_end {
                return 2;
            }
            if load16(udph, 2) != u64::from(port.to_be()) {
                return 2;
            }
            record_stats(0);
            swap_machdr(data);
            let tmp_ipv6 = (load64(ipv6h, 8), load64(ipv6h, 16));
            store64(ipv6h, 8, load64(ipv6h, 24));
            store64(ipv6h, 16, load64(ipv6h, 32));
            store64(ipv6h, 24, tmp_ipv6.0);
            store64(ipv6h, 32, tmp_ipv6.1);
            record_stats(3);
            return 3;
        }
        2
    }

    #[inline(always)]
    fn csum_fold_helper(csum: u32) -> u16 {
        let csum = (csum & 0xffff).wrapping_add(csum >> 16);
        !low16(u64::from((csum & 0xffff).wrapping_add(csum >> 16)))
    }

    #[inline(always)]
    fn csum_fold_udp_helper(csum: u32) -> u16 {
        let folded = csum_fold_helper(csum);
        if folded != 0 { folded } else { 0xffff }
    }

    #[inline(always)]
    fn resized(len: u32, offset: i16) -> u32 {
        let len = u16::from_be(low16(u64::from(len)));
        u32::from(len.wrapping_add(offset.cast_unsigned()).to_be())
    }

    #[inline(never)]
    fn update_pkt(
        packet: &mut [u8],
        offset: i16,
        udp_csum: &mut u32,
    ) -> *mut u8 {
        let packet = packet.as_mut_ptr_range();
        let data_end = packet.end;
        let data = packet.start;
        let eth = data;
        if data.wrapping_add(14) > data_end {
            return ptr::null_mut();
        }
        let h_proto = load16(eth, 12);
        let udph;
        if h_proto == u64::from(0x0800_u16.to_be()) {
            let iph = data.wrapping_add(14);
            if iph.wrapping_add(20) > data_end {
                return ptr::null_mut();
            }
            udph = eth.wrapping_add(20 + 14);
            if udph.is_null() || udph.wrapping_add(8) > data_end {
                return ptr::null_mut();
            }
            let len = low32(load16(iph, 2));
            let len_new = resized(len, offset);
            store16(iph, 2, u64::from(len_new));
            let seed = !low32(load16(iph, 10));
            let diff = bpf_csum_diff(
                (&raw const len).cast(),
                4,
                (&raw const len_new).cast(),
                4,
                u64::from(seed),
            )
            .cast_signed();
            let check = csum_fold_helper(low32(diff.cast_unsigned()));
            store16(iph, 10, u64::from(check));
        } else if h_proto == u64::from(0x86DD_u16.to_be()) {
            let ipv6h = data.wrapping_add(14);
            if ipv6h.wrapping_add(40) > data_end {
                return ptr::null_mut();
            }
            udph = eth.wrapping_add(40 + 14);
            if udph.is_null() || udph.wrapping_add(8) > data_end {
                return ptr::null_mut();
            }
            let len = low32(load16(ipv6h, 4));
            let len_new = resized(len, offset);
            store16(ipv6h, 4, u64::from(len_new));
        } else {
            return ptr::null_mut();
        }
        let len = low32(load16(udph, 4));
        let len_new = resized(len, offset);
        *udp_csum = !low32(load16(udph, 6));
        let diff = bpf_csum_diff(
            (&raw const len).cast(),
            4,
            (&raw const len_new).cast(),
            4,
            u64::from(*udp_csum),
        )
        .cast_signed();
        *udp_csum = low32(diff.cast_unsigned());
        let diff = bpf_csum_diff(
            (&raw const len).cast(),
            4,
            (&raw const len_new).cast(),
            4,
            u64::from(*udp_csum),
        )
        .cast_signed();
        *udp_csum = low32(diff.cast_unsigned());
        store16(udph, 4, u64::from(len_new));
        udph
    }

    #[inline(always)]
    fn xdp_adjst_tail_shrnk_data(
        context: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        offset: u16,
        hdr_len: u64,
        pulled: &mut [u8],
    ) -> i32 {
        let context = context.cast::<u8>();
        let mut tmp_buff = [0_u8; 256];
        let mut udp_csum: u32 = 0;
        let delta = 0_u16.wrapping_sub(offset).cast_signed();
        let udph = update_pkt(pulled, delta, &mut udp_csum);
        if udph.is_null() {
            return -1;
        }
        let buff_len = low32(bpf_xdp_get_buff_len(context));
        let offset: u16 = if (offset & 0x1ff) >= 256 {
            256
        } else {
            offset & 0xff
        };
        if offset == 0 {
            return -1;
        }
        if u64::from(buff_len.wrapping_sub(u32::from(offset))) < hdr_len {
            return -1;
        }
        let buff_pos = buff_len.wrapping_sub(u32::from(offset));
        let buff = tmp_buff.as_mut_ptr();
        if bpf_xdp_load_bytes(
            context,
            u64::from(buff_pos),
            buff,
            u64::from(u32::from(offset)),
        )
        .cast_signed()
            < 0
        {
            return -1;
        }
        let diff = bpf_csum_diff(
            tmp_buff.as_ptr(),
            u64::from(u32::from(offset)),
            ptr::null(),
            0,
            u64::from(udp_csum),
        )
        .cast_signed();
        udp_csum = low32(diff.cast_unsigned());
        store16(udph, 6, u64::from(csum_fold_udp_helper(udp_csum)));
        let delta = 0_i32.wrapping_sub(i32::from(offset));
        if bpf_xdp_adjust_tail(context, i64::from(delta).cast_unsigned())
            .cast_signed()
            < 0
        {
            return -1;
        }
        0
    }

    #[inline(always)]
    fn xdp_adjst_tail_grow_data(
        context: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        offset: u16,
        pulled: &mut [u8],
    ) -> i32 {
        let context = context.cast::<u8>();
        let map_xdp_setup = &MAP_XDP_SETUP;
        let mut udp_csum: u32 = 0;
        let udph = update_pkt(pulled, offset.cast_signed(), &mut udp_csum);
        if udph.is_null() {
            return -1;
        }
        let key: u32 = 3;
        let val = bpf_map_lookup_elem(map_xdp_setup, (&raw const key).cast());
        if val.is_null() {
            return -1;
        }
        let tag = low8(load32(val, 0));
        let tmp_buff = [tag; 256];
        let offset: u16 = if (offset & 0x1ff) >= 256 {
            256
        } else {
            offset & 0xff
        };
        if offset == 0 {
            return -1;
        }
        let diff = bpf_csum_diff(
            ptr::null(),
            0,
            tmp_buff.as_ptr(),
            u64::from(u32::from(offset)),
            u64::from(udp_csum),
        )
        .cast_signed();
        udp_csum = low32(diff.cast_unsigned());
        store16(udph, 6, u64::from(csum_fold_udp_helper(udp_csum)));
        let buff_len = low32(bpf_xdp_get_buff_len(context));
        if bpf_xdp_adjust_tail(
            context,
            i64::from(i32::from(offset)).cast_unsigned(),
        )
        .cast_signed()
            < 0
        {
            let fmt = *b"Failed to adjust tail\n\0";
            bpf_trace_printk(fmt.as_ptr(), 23);
            return -1;
        }
        let buff = tmp_buff.as_ptr();
        if bpf_xdp_store_bytes(
            context,
            u64::from(buff_len),
            buff,
            u64::from(u32::from(offset)),
        )
        .cast_signed()
            < 0
        {
            return -1;
        }
        0
    }

    #[inline(always)]
    fn xdp_adjst_tail(
        context: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        port: u16,
        pulled_eth: &[u8],
        pulled: &mut [u8],
    ) -> i32 {
        let context = context.cast::<u8>();
        let map_xdp_setup = &MAP_XDP_SETUP;
        let udph = filter_udphdr(context.cast(), port, pulled_eth, pulled);
        if udph.is_null() {
            return 2;
        }
        let hdr_len = address(udph)
            .wrapping_sub(address(pulled.as_ptr()))
            .wrapping_add(8);
        let key: u32 = 2;
        let adjust_offset =
            bpf_map_lookup_elem(map_xdp_setup, (&raw const key).cast());
        if adjust_offset.is_null() {
            return 2;
        }
        let ret = if low32(load32(adjust_offset, 0)).cast_signed() < 0 {
            let adjust = low32(load32(adjust_offset, 0)).cast_signed();
            let offset =
                low16(u64::from(0_i32.wrapping_sub(adjust).cast_unsigned()));
            xdp_adjst_tail_shrnk_data(context.cast(), offset, hdr_len, pulled)
        } else {
            let offset = low16(load32(adjust_offset, 0));
            xdp_adjst_tail_grow_data(context.cast(), offset, pulled)
        };
        if ret != 0 {
            record_stats(4);
            return 0;
        }
        record_stats(1);
        2
    }

    #[inline(always)]
    fn xdp_adjst_head_shrnk_data(
        context: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        hdr_len: u64,
        offset: u32,
        pulled: &mut [u8],
    ) -> i32 {
        let context = context.cast::<u8>();
        let mut tmp_buff = [0_u8; 256];
        let mut udp_csum: u32 = 0;
        let delta = low16(u64::from(0_u32.wrapping_sub(offset))).cast_signed();
        let udph = update_pkt(pulled, delta, &mut udp_csum);
        if udph.is_null() {
            return -1;
        }
        let offset: u32 = if (offset & 0x1ff) >= 256 {
            256
        } else {
            offset & 0xff
        };
        if offset == 0 {
            return -1;
        }
        let buff = tmp_buff.as_mut_ptr();
        if bpf_xdp_load_bytes(
            context,
            u64::from(low32(hdr_len)),
            buff,
            u64::from(offset),
        )
        .cast_signed()
            < 0
        {
            return -1;
        }
        let diff = bpf_csum_diff(
            tmp_buff.as_ptr(),
            u64::from(offset),
            ptr::null(),
            0,
            u64::from(udp_csum),
        )
        .cast_signed();
        udp_csum = low32(diff.cast_unsigned());
        store16(udph, 6, u64::from(csum_fold_udp_helper(udp_csum)));
        if bpf_xdp_load_bytes(context, 0, tmp_buff.as_mut_ptr(), 256)
            .cast_signed()
            < 0
        {
            return -1;
        }
        if bpf_xdp_adjust_head(
            context,
            i64::from(offset.cast_signed()).cast_unsigned(),
        )
        .cast_signed()
            < 0
        {
            return -1;
        }
        if offset > 256 {
            return -1;
        }
        if hdr_len > 256 || hdr_len == 0 {
            return -1;
        }
        let hdr_len = hdr_len & 0xff;
        if hdr_len == 0 {
            return -1;
        }
        let buff = tmp_buff.as_ptr();
        if bpf_xdp_store_bytes(context, 0, buff, u64::from(low32(hdr_len)))
            .cast_signed()
            < 0
        {
            return -1;
        }
        0
    }

    #[inline(always)]
    fn xdp_adjst_head_grow_data(
        context: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        hdr_len: u64,
        offset: u32,
        pulled: &mut [u8],
    ) -> i32 {
        let context = context.cast::<u8>();
        let map_xdp_setup = &MAP_XDP_SETUP;
        let mut frame = [0_u8; 320];
        let r10 = frame.as_mut_ptr().wrapping_add(320);
        let hdr_buff = r10.wrapping_sub(320);
        let data_buff = r10.wrapping_sub(256);
        let mut udp_csum: u32 = 0;
        let delta = low16(u64::from(offset)).cast_signed();
        let udph = update_pkt(pulled, delta, &mut udp_csum);
        if udph.is_null() {
            return -1;
        }
        let key: u32 = 3;
        let val = bpf_map_lookup_elem(map_xdp_setup, (&raw const key).cast());
        if val.is_null() {
            return -1;
        }
        let tag = load32(val, 0) & 0xff;
        for i in 0..256 {
            store8(data_buff, i, tag);
        }
        let offset: u32 = if (offset & 0x1ff) >= 256 {
            256
        } else {
            offset & 0xff
        };
        if offset == 0 {
            return -1;
        }
        let diff = bpf_csum_diff(
            ptr::null(),
            0,
            data_buff,
            u64::from(offset),
            u64::from(udp_csum),
        )
        .cast_signed();
        udp_csum = low32(diff.cast_unsigned());
        store16(udph, 6, u64::from(csum_fold_udp_helper(udp_csum)));
        if hdr_len > 256 || hdr_len == 0 {
            return -1;
        }
        let hdr_len = hdr_len & 0xff;
        if hdr_len == 0 {
            return -1;
        }
        if bpf_xdp_load_bytes(context, 0, hdr_buff, u64::from(low32(hdr_len)))
            .cast_signed()
            < 0
        {
            return -1;
        }
        if offset > 256 {
            return -1;
        }
        let delta = 0_i32.wrapping_sub(offset.cast_signed());
        if bpf_xdp_adjust_head(context, i64::from(delta).cast_unsigned())
            .cast_signed()
            < 0
        {
            return -1;
        }
        if bpf_xdp_store_bytes(context, 0, hdr_buff, u64::from(low32(hdr_len)))
            .cast_signed()
            < 0
        {
            return -1;
        }
        if bpf_xdp_store_bytes(
            context,
            u64::from(low32(hdr_len)),
            data_buff,
            u64::from(offset),
        )
        .cast_signed()
            < 0
        {
            return -1;
        }
        0
    }

    #[inline(always)]
    fn xdp_head_adjst(
        context: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        port: u16,
        pulled_eth: &[u8],
        pulled: &mut [u8],
    ) -> i32 {
        let context = context.cast::<u8>();
        let map_xdp_setup = &MAP_XDP_SETUP;
        let udph_ptr = filter_udphdr(context.cast(), port, pulled_eth, pulled);
        if udph_ptr.is_null() {
            return 2;
        }
        let hdr_len = low32(
            address(udph_ptr)
                .wrapping_sub(address(pulled.as_ptr()))
                .wrapping_add(8),
        );
        let key: u32 = 2;
        let val = bpf_map_lookup_elem(map_xdp_setup, (&raw const key).cast());
        if val.is_null() {
            return 2;
        }
        let size: u32 = match low32(load32(val, 0)).cast_signed() {
            -16 | 16 => 16,
            -32 | 32 => 32,
            -64 | 64 => 64,
            -128 | 128 => 128,
            -256 | 256 => 256,
            _ => {
                let fmt = *b"Invalid adjustment offset: %d\n\0";
                bpf_trace_printk(fmt.as_ptr(), 31);
                record_stats(4);
                return 0;
            }
        };
        let hdr_len = u64::from(hdr_len);
        let res = if low32(load32(val, 0)).cast_signed() < 0 {
            xdp_adjst_head_grow_data(context.cast(), hdr_len, size, pulled)
        } else {
            xdp_adjst_head_shrnk_data(context.cast(), hdr_len, size, pulled)
        };
        if res != 0 {
            record_stats(4);
            return 0;
        }
        record_stats(1);
        2
    }

    #[inline(never)]
    fn xdp_prog_common(
        context: *const XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        pulled_eth: &[u8],
        pulled: &mut [u8],
    ) -> i32 {
        let context = context.cast::<u8>();
        let map_xdp_setup = &MAP_XDP_SETUP;
        let mut key: u32 = 0;
        let mode = bpf_map_lookup_elem(map_xdp_setup, (&raw const key).cast());
        if mode.is_null() {
            return 2;
        }
        key = 1;
        let port = bpf_map_lookup_elem(map_xdp_setup, (&raw const key).cast());
        if port.is_null() {
            return 2;
        }
        let port = low16(load32(port, 0));
        match low32(load32(mode, 0)).cast_signed() {
            0 => xdp_mode_pass(context.cast(), port, pulled_eth, pulled),
            1 => {
                xdp_mode_drop_handler(context.cast(), port, pulled_eth, pulled)
            }
            2 => xdp_mode_tx_handler(context.cast(), port, pulled_eth, pulled),
            3 => xdp_adjst_tail(context.cast(), port, pulled_eth, pulled),
            4 => xdp_head_adjst(context.cast(), port, pulled_eth, pulled),
            _ => 2,
        }
    }

    #[inline(never)]
    fn xdp_prog(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        pulled_eth: &[u8],
        pulled: &mut [u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let ret = xdp_prog_common(context.cast(), pulled_eth, pulled);
        u64::from(ret.cast_unsigned())
    }

    #[inline(never)]
    fn xdp_prog_frags(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        pulled_eth: &[u8],
        pulled: &mut [u8],
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let ret = xdp_prog_common(context.cast(), pulled_eth, pulled);
        u64::from(ret.cast_unsigned())
    }

    pending!(xdp_prog, xdp_prog_frags => [LinuxSafe, XDP]);
};

/// `tools/testing/selftests/net/nat6to4.bpf.c:48` to `:283`: the `tc`
/// programs `sched_cls_ingress6_nat_6_prog` and
/// `sched_cls_egress4_snat4_prog` (`skb->pkt_type` 4, `protocol` 16,
/// `ifindex` 40 of `struct __sk_buff`). The first returns `TC_ACT_OK` (0)
/// unless the packet comes to the host as Ethernet and IPv6 (version 6 in the
/// high half of the first byte, `payload_len` at 4 up to `0xFFFF - 20`,
/// `nexthdr` at 6 TCP, UDP, GRE or ESP), builds the IPv4 header
/// (`0x45`, the traffic class from `priority` and `flow_lbl[0]`, `tot_len`,
/// `frag_off` `IP_DF`, `ttl` from `hop_limit` 7, the addresses `0x0201a8c0`
/// and `0x0101a8c0`) and its checksum over its 10 words, sums the negated 20
/// words of the IPv6 header, changes the protocol through
/// `bpf_skb_change_proto` (`TC_ACT_OK` at a failure), updates the checksum,
/// checks the pulled packet for 34 bytes (`TC_ACT_SHOT` 2 otherwise), writes
/// both headers and returns `bpf_redirect(skb->ifindex, BPF_F_INGRESS)`. The
/// second returns `TC_ACT_OK` unless the packet holds Ethernet and a 20-byte
/// IPv4 header (`ihl` 5) with a correct checksum, `tot_len` from 20 to `0xFFFF
/// - 40`, no fragment bits past `IP_DF`, and TCP, GRE, ESP or UDP with a
/// nonzero checksum (the UDP header checked against `data_end` from `data +
/// 20`), builds the IPv6 header for `2001:db8::1` to `2001:db8::2` and its
/// sum over 20 words, changes the protocol, updates the checksum, checks the
/// pulled packet for 54 bytes and writes both headers. `nat6to4.sh` attaches
/// both through `tc filter add ... bpf object-file nat6to4.bpf.o section
/// ...`, failing the run where the load fails: the kernel loads both
/// programs.
const _: () = {
    #[inline(always)]
    fn sum_words(bytes: &[u8], negate: bool) -> u32 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < bytes.len() {
            let word = u32::from(u16::from_le_bytes([bytes[i], bytes[i + 1]]));
            sum = sum.wrapping_add(if negate { !word } else { word });
            i += 2;
        }
        sum
    }

    #[inline(always)]
    fn store_bytes(target: *mut u8, bytes: &[u8]) {
        let mut i = 0;
        while i < bytes.len() {
            store8(
                target,
                isize::try_from(i).unwrap_or(0),
                u64::from(bytes[i]),
            );
            i += 1;
        }
    }

    #[inline(never)]
    fn sched_cls_ingress6_nat_6_prog(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        pulled: &mut [u8],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let eth = range.start;
        let ip6 = eth.wrapping_add(14);
        if load32(skb, 4) != 0 {
            return 0;
        }
        if load32(skb, 16) != u64::from(0x86DD_u16.to_be()) {
            return 0;
        }
        if range.start.wrapping_add(14 + 40) > range.end {
            return 0;
        }
        if load16(eth, 12) != u64::from(0x86DD_u16.to_be()) {
            return 0;
        }
        if load8(ip6, 0) >> 4 != 6 {
            return 0;
        }
        let payload_len = u16::from_be(low16(load16(ip6, 4)));
        if u64::from(payload_len) > 0xFFFF - 20 {
            return 0;
        }
        let nexthdr = low8(load8(ip6, 6));
        if !matches!(nexthdr, 6 | 17 | 47 | 50) {
            return 0;
        }
        let mut eth2 = [0_u8; 14];
        let mut i = 0;
        while i < 14 {
            eth2[i] = low8(load8(eth, isize::try_from(i).unwrap_or(0)));
            i += 1;
        }
        eth2[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        let mut ip = [0_u8; 20];
        ip[0] = 0x45;
        ip[1] = (low8(load8(ip6, 0)) & 0xf)
            .wrapping_shl(4)
            .wrapping_add(low8(load8(ip6, 1)) >> 4);
        ip[2..4].copy_from_slice(&payload_len.wrapping_add(20).to_be_bytes());
        ip[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
        ip[8] = low8(load8(ip6, 7));
        ip[9] = nexthdr;
        ip[12..16].copy_from_slice(&0x0201a8c0_u32.to_le_bytes());
        ip[16..20].copy_from_slice(&0x0101a8c0_u32.to_le_bytes());
        let mut sum4 = sum_words(&ip, false);
        sum4 = (sum4 & 0xFFFF) + (sum4 >> 16);
        sum4 = (sum4 & 0xFFFF) + (sum4 >> 16);
        ip[10..12].copy_from_slice(&low16(u64::from(!sum4)).to_le_bytes());
        let mut ip6_bytes = [0_u8; 40];
        let mut i = 0;
        while i < 40 {
            ip6_bytes[i] = low8(load8(ip6, isize::try_from(i).unwrap_or(0)));
            i += 1;
        }
        let sum6 = sum_words(&ip6_bytes, true);
        if bpf_skb_change_proto(skb, u64::from(0x0800_u16.to_be()), 0)
            .cast_signed()
            != 0
        {
            return 0;
        }
        bpf_csum_update(skb, u64::from(sum6));
        let range = pulled.as_mut_ptr_range();
        if range.start.wrapping_add(14 + 20) > range.end {
            return 2;
        }
        let new_eth = range.start;
        store_bytes(new_eth, &eth2);
        store_bytes(new_eth.wrapping_add(14), &ip);
        bpf_redirect(u64::from(low32(load32(skb, 40))), 1)
    }

    #[inline(never)]
    fn sched_cls_egress4_snat4_prog(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        pulled: &mut [u8],
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let data = range.start;
        let eth = data;
        let ip4 = eth.wrapping_add(14);
        if load32(skb, 16) != u64::from(0x0800_u16.to_be()) {
            return 0;
        }
        if data.wrapping_add(14 + 40) > range.end {
            return 0;
        }
        if load16(eth, 12) != u64::from(0x0800_u16.to_be()) {
            return 0;
        }
        if load8(ip4, 0) >> 4 != 4 {
            return 0;
        }
        if load8(ip4, 0) & 0xf != 5 {
            return 0;
        }
        let tot_len = u16::from_be(low16(load16(ip4, 2)));
        if u64::from(tot_len) > 0xFFFF - 40 {
            return 0;
        }
        let mut ip4_bytes = [0_u8; 20];
        let mut i = 0;
        while i < 20 {
            ip4_bytes[i] = low8(load8(ip4, isize::try_from(i).unwrap_or(0)));
            i += 1;
        }
        let mut sum4 = sum_words(&ip4_bytes, false);
        sum4 = (sum4 & 0xFFFF) + (sum4 >> 16);
        sum4 = (sum4 & 0xFFFF) + (sum4 >> 16);
        if sum4 != 0xFFFF {
            return 0;
        }
        if tot_len < 20 {
            return 0;
        }
        if load16(ip4, 6) & u64::from(!0x4000_u16.to_be()) != 0 {
            return 0;
        }
        let protocol = low8(load8(ip4, 9));
        match protocol {
            6 | 47 | 50 => {}
            17 => {
                if data.wrapping_add(20 + 8) > range.end {
                    return 0;
                }
                if load16(ip4.wrapping_add(20), 6) == 0 {
                    return 0;
                }
            }
            _ => return 0,
        }
        let mut eth2 = [0_u8; 14];
        let mut i = 0;
        while i < 14 {
            eth2[i] = low8(load8(eth, isize::try_from(i).unwrap_or(0)));
            i += 1;
        }
        eth2[12..14].copy_from_slice(&0x86DD_u16.to_be_bytes());
        let tos = low8(load8(ip4, 1));
        let mut ip6 = [0_u8; 40];
        ip6[0] = (6 << 4) | (tos >> 4);
        ip6[1] = (tos & 0xF) << 4;
        ip6[4..6].copy_from_slice(&tot_len.wrapping_sub(20).to_be_bytes());
        ip6[6] = protocol;
        ip6[7] = low8(load8(ip4, 8));
        ip6[8..12].copy_from_slice(&0x20010db8_u32.to_be_bytes());
        ip6[20..24].copy_from_slice(&1_u32.to_be_bytes());
        ip6[24..28].copy_from_slice(&0x20010db8_u32.to_be_bytes());
        ip6[36..40].copy_from_slice(&2_u32.to_be_bytes());
        let sum6 = sum_words(&ip6, false);
        if bpf_skb_change_proto(skb, u64::from(0x86DD_u16.to_be()), 0)
            .cast_signed()
            != 0
        {
            return 0;
        }
        bpf_csum_update(skb, u64::from(sum6));
        let range = pulled.as_mut_ptr_range();
        if range.start.wrapping_add(14 + 40) > range.end {
            return 2;
        }
        let new_eth = range.start;
        store_bytes(new_eth, &eth2);
        store_bytes(new_eth.wrapping_add(14), &ip6);
        0
    }

    pending!(
        sched_cls_ingress6_nat_6_prog,
        sched_cls_egress4_snat4_prog,
        => [LinuxSafe, XDP]
    );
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

    holds!(ldxb_0offset, ldxb_small_offset, ldxb_large_offset => [EBPF]);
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

            pending!($name => [EBPF]);
        )+
    }

    tcp_sack! {
        tcp_sack_match: 78;
        tcp_sack_nomatch: 66;
    }
};
