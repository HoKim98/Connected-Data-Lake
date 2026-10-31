//! Sockets: the socket a context answers and its null check, the fields of
//! `struct bpf_sock`, `struct bpf_tcp_sock` and `struct bpf_xdp_sock` each
//! socket pointer type admits at each size, the socket helpers and the
//! pointer types they take and answer, the references a socket map lookup
//! acquires and `bpf_sk_release` releases, socket storage, the reuseport
//! selection, the fields the attach type of a `cgroup/sock` program hides,
//! the packet pointers a pulling helper or a tail call in a local function
//! ends, and the program types that update and delete in a socket map.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_sock.c`: `skb_sk_no_null_check`,
//!   `sk_family_non_fullsock_field_1`, `sk_rx_queue_mapping_no_sign_ext`,
//!   `sk_rx_queue_mapping_narrow_load_mask`, `sk_sk_type_fullsock_field_1`,
//!   `sk_no_skb_sk_check_1`, `no_null_check_on_ret_1`,
//!   `sk_sk_type_fullsock_field_2`, `sk_family_non_fullsock_field_2`,
//!   `sk_sk_state_narrow_load`, `port_word_load_backward_compatibility`,
//!   `sk_dst_port_half_load`, `dst_port_half_load_invalid_1`,
//!   `sk_dst_port_byte_load`, `dst_port_byte_load_invalid`,
//!   `dst_port_half_load_invalid_2`, `dst_ip6_load_2nd_byte`,
//!   `sk_sk_type_narrow_load`, `sk_sk_protocol_narrow_load`,
//!   `skb_sk_beyond_last_field_1`, `sk_no_skb_sk_check_2`,
//!   `no_null_check_on_ret_2`, `skb_sk_tp_snd_cwnd_1`, `skb_sk_tp_bytes_acked`,
//!   `skb_sk_beyond_last_field_2`, `skb_sk_tp_snd_cwnd_2`,
//!   `bpf_sk_release_skb_sk`, `bpf_sk_fullsock_skb_sk`, `bpf_tcp_sock_skb_sk`,
//!   `sk_null_0_value_null`, `sk_1_1_value_1`, `stack_value_1_stack_value`,
//!   `map_lookup_elem_smap_key`, `xskmap_key_xs_queue_id`,
//!   `map_lookup_elem_sockmap_key`, `map_lookup_elem_sockhash_key`,
//!   `field_bpf_sk_release_sk_1`, `field_bpf_sk_release_sk_2`,
//!   `ctx_reuseport_array_key_flags`, `reuseport_ctx_sockmap_key_flags`,
//!   `reuseport_ctx_sockhash_key_flags`, `of_bpf_skc_to_helpers`,
//!   `post_bind4_read_src_ip6`, `post_bind4_read_mark`,
//!   `post_bind6_read_src_ip4`, `sock_create_read_src_port`,
//!   `invalidate_pkt_pointers_from_global_func` with `skb_pull_data1` and
//!   `skb_pull_data2`, `invalidate_xdp_pkt_pointers_from_global_func` with
//!   `xdp_pull_data1` and `xdp_pull_data2`, `invalidate_xdp_pkt_pointers`,
//!   `invalidate_pkt_pointers_by_global_tail_call` with `tail_call`,
//!   `invalidate_pkt_pointers_by_static_tail_call` with `static_tail_call`,
//!   `invalidate_pkt_pointers_by_tail_call`.
//! - `progs/verifier_sockmap_mutate.c`: `test_sched_act`, `test_sched_cls`,
//!   `test_flow_dissector_delete`, `test_flow_dissector_update`,
//!   `test_trace_iter`, `test_raw_tp_delete`, `test_raw_tp_update`,
//!   `test_sk_lookup`, `test_sk_reuseport`, `test_socket_filter`,
//!   `test_sockops_delete`, `test_sockops_update`,
//!   `test_sockops_update_dedicated`, `test_xdp`.
//! - `progs/test_sockmap_invalid_update.c`, with the verdict
//!   `prog_tests/sockmap_basic.c` states on its `__open_and_load`:
//!   `bpf_sockmap`.
//! - `progs/test_sk_lookup.c`, with the verdict `prog_tests/sk_lookup.c` states
//!   on its `__open_and_load`: `lookup_pass`, `lookup_drop`, `check_ifindex`,
//!   `reuseport_pass`, `reuseport_drop`, `redir_port`, `redir_ip4`,
//!   `redir_ip6`, `select_sock_a`, `select_sock_a_no_reuseport`,
//!   `select_sock_b`, `sk_assign_eexist`, `sk_assign_replace_flag`,
//!   `sk_assign_null`, `access_ctx_sk`, `ctx_narrow_access`,
//!   `sk_assign_esocknosupport`, `multi_prog_pass1`, `multi_prog_pass2`,
//!   `multi_prog_drop1`, `multi_prog_drop2`, `multi_prog_redir1`,
//!   `multi_prog_redir2`.
//! - `progs/cgroup_skb_sk_lookup_kern.c`, `progs/vrf_socket_lookup.c`,
//!   `progs/test_sock_fields.c`, `progs/test_select_reuseport_kern.c`,
//!   `progs/test_migrate_reuseport.c`, `progs/test_sk_assign.c` and
//!   `progs/test_sk_assign_libbpf.c`, `progs/test_assign_reuse.c` and
//!   `progs/udp_limit.c`, with the verdicts
//!   `prog_tests/cgroup_skb_sk_lookup.c`, `prog_tests/vrf_socket_lookup.c`,
//!   `prog_tests/sock_fields.c`, `prog_tests/select_reuseport.c`,
//!   `prog_tests/migrate_reuseport.c`, `prog_tests/sk_assign.c`,
//!   `prog_tests/assign_reuse.c` and `prog_tests/udp_limit.c` state on their
//!   loads: `ingress_lookup`; `tc_socket_lookup`, `xdp_socket_lookup`;
//!   `egress_read_sock_fields`, `ingress_read_sock_fields`, `read_sk_dst_port`;
//!   `_select_by_skb_data`; `drop_ack`, `migrate_reuseport`;
//!   `bpf_sk_assign_test`; `reuse_accept`, `reuse_drop`, `tc_main`; `sock`,
//!   `sock_release`.
//! - `progs/mptcp_sock.c`, `progs/mptcp_subflow.c` with `progs/mptcp_bpf.h` and
//!   `progs/mptcpify.c`, with the verdicts `prog_tests/mptcp.c` states on their
//!   `__open_and_load`: `_sockops`, `trace_mptcp_pm_new_connection`;
//!   `mptcp_subflow`, `_getsockopt_subflow`; `mptcpify`.
//! - `progs/test_skc_to_unix_sock.c`, with the verdict
//!   `prog_tests/skc_to_unix_sock.c` states: `unix_listen`.
//! - `progs/sk_bypass_prot_mem.c` with `progs/err.h`, with the verdict
//!   `prog_tests/sk_bypass_prot_mem.c` states: `fentry_tcp_init_sock`,
//!   `fentry_udp_init_sock`, `sock_create`.
//! - `progs/cgroup_tcp_skb.c` with `cgroup_tcp_skb.h`, with the verdict
//!   `prog_tests/cgroup_tcp_skb.c` states: `server_egress`, `server_ingress`,
//!   `server_egress_srv`, `server_ingress_srv`, `client_egress_srv`,
//!   `client_ingress_srv`, `client_egress`, `client_ingress` with the global
//!   function `needed_tcp_pkt`.
//! - outside `tools/testing/selftests/bpf`: the `socket` programs
//!   `tools/testing/selftests/net/reuseport_bpf.c` and
//!   `tools/testing/selftests/net/reuseport_bpf_numa.c` load through
//!   `BPF_PROG_LOAD` for `SO_ATTACH_REUSEPORT_EBPF`:
//!   `reuseport_bpf_attach_ebpf_5`, `reuseport_bpf_attach_ebpf_10`,
//!   `reuseport_bpf_attach_ebpf_20`,
//!   `reuseport_bpf_test_filter_no_reuseport_ecode`,
//!   `reuseport_bpf_numa_attach_bpf`; and the `socket` program
//!   `tools/testing/selftests/net/psock_fanout.c` loads for
//!   `PACKET_FANOUT_DATA`: `psock_fanout_sock_fanout_set_ebpf`.
//!
//! The offsets stand as the uapi header lays the structs out: `struct
//! bpf_sock` holds 80 bytes (`bound_dev_if` 0, `family` 4, `type` 8,
//! `protocol` 12, `mark` 16, `priority` 20, `src_ip4` 24, `src_ip6` 28 to
//! 40, `src_port` 44, `dst_port` 48, 16 bits of padding at 50, `dst_ip4` 52,
//! `dst_ip6` 56 to 68, `state` 72, `rx_queue_mapping` 76); `struct
//! bpf_tcp_sock` 112 bytes (`snd_cwnd` 0, twenty 4-byte fields to
//! `sacked_out` 76, `bytes_received` 80, `bytes_acked` 88, `dsack_dups` 96,
//! `delivered` 100, `delivered_ce` 104, `icsk_retransmits` 108); `struct
//! bpf_xdp_sock` 4 bytes (`queue_id` 0). A `sock_common` pointer (`skb->sk`)
//! hides `type` to `priority` (8 to 23); every pointer admits 1-, 2- and
//! 4-byte loads of `state`, `family`, `type`, `protocol`, `src_port`,
//! `rx_queue_mapping`, `src_ip4`, `src_ip6`, `dst_ip4` and `dst_ip6` at an
//! offset inside the 4-byte field that the size divides, 4-byte loads of
//! the other fields, and 2-byte and 4-byte loads of `dst_port`, 1-byte loads
//! at 48 and 49; `struct bpf_tcp_sock` admits 8-byte loads of
//! `bytes_received` and `bytes_acked` and 4-byte loads of every other field
//! below 112. `TCX_PASS` is 0, `TCX_DROP` 2, `XDP_DROP` 1 and `XDP_PASS` 2.

use core::{
    mem::MaybeUninit,
    ptr,
    sync::atomic::{
        AtomicI32,
        Ordering::{Relaxed, SeqCst},
    },
};

use super::*;

/// `progs/verifier_sock.c:56` to `:126`, "skb->sk: no NULL check", "skb->sk:
/// sk->family [non fullsock field]", "skb->sk: sk->rx_queue_mapping [no
/// sign extension]" and "skb->sk: sk->rx_queue_mapping [narrow load mask]":
/// `r1 = skb->sk` (`struct __sk_buff` 168) and a 4-byte load at 0 through it
/// before any null check; past the null check, a 4-byte load of `family`
/// (4) of a `cgroup/skb` program; and in a `socket` program, a 4-byte load
/// of `rx_queue_mapping` (76) shifted right by 32 and a 2-byte load of it
/// shifted right by 16, `0xdead` on the null side. `__failure
/// __msg("invalid mem access 'sock_common_or_null'") __failure_unpriv` and
/// `__success __success_unpriv __retval(0)` (three times): the kernel ends
/// the load of the first program and loads the other three.
///
/// The unprivileged loader reads as `skb_sk_no_null_check_unprivileged`,
/// `sk_family_non_fullsock_field_1_unprivileged`,
/// `sk_rx_queue_mapping_no_sign_ext_unprivileged` and
/// `sk_rx_queue_mapping_narrow_load_mask_unprivileged`: the kernel loads
/// `sk_family_non_fullsock_field_1`, `sk_rx_queue_mapping_no_sign_ext` and
/// `sk_rx_queue_mapping_narrow_load_mask` and ends `skb_sk_no_null_check` for
/// it.
const _: () = {
    #[inline(never)]
    fn skb_sk_no_null_check(context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        let _r0 = load32(r1, 0);
        0
    }

    #[inline(never)]
    fn skb_sk_no_null_check_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        let _r0 = load32(r1, 0);
        0
    }

    #[inline(never)]
    fn sk_family_non_fullsock_field_1(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let _r0 = load32(r1, 4);
        0
    }

    #[inline(never)]
    fn sk_family_non_fullsock_field_1_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let _r0 = load32(r1, 4);
        0
    }

    #[inline(never)]
    fn sk_rx_queue_mapping_no_sign_ext(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0xdead;
        }
        let r0 = load32(r1, 76);
        r0 >> 32
    }

    #[inline(never)]
    fn sk_rx_queue_mapping_no_sign_ext_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0xdead;
        }
        let r0 = load32(r1, 76);
        r0 >> 32
    }

    #[inline(never)]
    fn sk_rx_queue_mapping_narrow_load_mask(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0xdead;
        }
        let r0 = load16(r1, 76);
        r0 >> 16
    }

    #[inline(never)]
    fn sk_rx_queue_mapping_narrow_load_mask_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0xdead;
        }
        let r0 = load16(r1, 76);
        r0 >> 16
    }

    pending!(
        sk_family_non_fullsock_field_1,
        sk_family_non_fullsock_field_1_unprivileged,
        sk_rx_queue_mapping_no_sign_ext,
        sk_rx_queue_mapping_no_sign_ext_unprivileged,
        sk_rx_queue_mapping_narrow_load_mask,
        sk_rx_queue_mapping_narrow_load_mask_unprivileged,
        => [LinuxSafe, XDP]
    );
    breaks!(
        skb_sk_no_null_check,
        skb_sk_no_null_check_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sock.c:129` to `:185`, "skb->sk: sk->type [fullsock
/// field]", "bpf_sk_fullsock(skb->sk): no !skb->sk check" and
/// "sk_fullsock(skb->sk): no NULL check on ret": past the null check of
/// `skb->sk`, a 4-byte load of `type` (8) through the `sock_common` pointer;
/// `bpf_sk_fullsock(skb->sk)` before the null check of `skb->sk`; and a
/// 4-byte load of `type` through the answer of `bpf_sk_fullsock` before its
/// null check. `__failure __msg("invalid sock_common access")`,
/// `__msg("type=sock_common_or_null expected=sock_common")` and
/// `__msg("invalid mem access 'sock_or_null'")`, each with
/// `__failure_unpriv`: the kernel ends the load of the three programs.
///
/// The unprivileged loader reads as `sk_sk_type_fullsock_field_1_unprivileged`,
/// `sk_no_skb_sk_check_1_unprivileged` and
/// `no_null_check_on_ret_1_unprivileged`: the kernel ends the loads for it.
const _: () = {
    #[inline(never)]
    fn sk_sk_type_fullsock_field_1(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn sk_sk_type_fullsock_field_1_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn sk_no_skb_sk_check_1(context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        let _r0 = bpf_sk_fullsock(r1.cast());
        0
    }

    #[inline(never)]
    fn sk_no_skb_sk_check_1_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        let _r0 = bpf_sk_fullsock(r1.cast());
        0
    }

    #[inline(never)]
    fn no_null_check_on_ret_1(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        let _r0 = load32(r0.cast(), 8);
        0
    }

    #[inline(never)]
    fn no_null_check_on_ret_1_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        let _r0 = load32(r0.cast(), 8);
        0
    }

    breaks!(
        sk_sk_type_fullsock_field_1,
        sk_sk_type_fullsock_field_1_unprivileged,
        sk_no_skb_sk_check_1,
        sk_no_skb_sk_check_1_unprivileged,
        no_null_check_on_ret_1,
        no_null_check_on_ret_1_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sock.c:188` to `:502`, the loads through the full socket
/// `bpf_sk_fullsock(skb->sk)` answers past both null checks of a
/// `cgroup/skb` program ("sk_fullsock(skb->sk): sk->type [fullsock field]"
/// to "sk_fullsock(skb->sk): beyond last field"): 4-byte loads of `type`
/// (8) and `family` (4), a 1-byte load of `state` (72), a 4-byte and a
/// 2-byte load of `dst_port` (48), a 2-byte load at `offsetof(struct
/// bpf_sock, dst_port) + 2` (50), 1-byte loads at 48 and at `offsetof(struct
/// bpf_sock, dst_port) + 1` (49), a 1-byte load at `offsetof(struct
/// bpf_sock, dst_port) + 2` (50), a 2-byte load at `offsetofend(struct
/// bpf_sock, dst_port)` (50), a 1-byte load at `offsetof(struct bpf_sock,
/// dst_ip6[0]) + 1` (57), 1-byte loads of `type` (8) and `protocol` (12),
/// and a 4-byte load at `offsetofend(struct bpf_sock, rx_queue_mapping)`
/// (80); `sk->family` returns the null answer of `bpf_sk_fullsock` (0) on
/// its null side. `__success __success_unpriv __retval(0)` for each load
/// the field admits, and `__failure __msg("invalid sock access")
/// __failure_unpriv` for the loads at 50 (three times) and at 80: the
/// kernel loads nine programs and ends the load of four.
///
/// The unprivileged loader reads as `sk_sk_type_fullsock_field_2_unprivileged`,
/// `sk_family_non_fullsock_field_2_unprivileged`,
/// `sk_sk_state_narrow_load_unprivileged`,
/// `port_word_load_backward_compatibility_unprivileged`,
/// `sk_dst_port_half_load_unprivileged`,
/// `dst_port_half_load_invalid_1_unprivileged`,
/// `sk_dst_port_byte_load_unprivileged`,
/// `dst_port_byte_load_invalid_unprivileged`,
/// `dst_port_half_load_invalid_2_unprivileged`,
/// `dst_ip6_load_2nd_byte_unprivileged`, `sk_sk_type_narrow_load_unprivileged`,
/// `sk_sk_protocol_narrow_load_unprivileged` and
/// `skb_sk_beyond_last_field_1_unprivileged`: the kernel loads
/// `sk_sk_type_fullsock_field_2`, `sk_family_non_fullsock_field_2`,
/// `sk_sk_state_narrow_load`, `port_word_load_backward_compatibility`,
/// `sk_dst_port_half_load`, `sk_dst_port_byte_load`, `dst_ip6_load_2nd_byte`,
/// `sk_sk_type_narrow_load` and `sk_sk_protocol_narrow_load` and ends
/// `dst_port_half_load_invalid_1`, `dst_port_byte_load_invalid`,
/// `dst_port_half_load_invalid_2` and `skb_sk_beyond_last_field_1` for it.
const _: () = {
    #[inline(never)]
    fn sk_sk_type_fullsock_field_2(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0.cast(), 8);
        0
    }

    #[inline(never)]
    fn sk_sk_type_fullsock_field_2_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0.cast(), 8);
        0
    }

    #[inline(never)]
    fn sk_family_non_fullsock_field_2(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0.cast(), 4);
        0
    }

    #[inline(never)]
    fn sk_family_non_fullsock_field_2_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0.cast(), 4);
        0
    }

    #[inline(never)]
    fn sk_sk_state_narrow_load(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load8(r0.cast(), 72);
        0
    }

    #[inline(never)]
    fn sk_sk_state_narrow_load_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load8(r0.cast(), 72);
        0
    }

    #[inline(never)]
    fn port_word_load_backward_compatibility(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0.cast(), 48);
        0
    }

    #[inline(never)]
    fn port_word_load_backward_compatibility_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168)).cast::<u8>();
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0.cast(), 48);
        0
    }

    #[inline(never)]
    fn sk_dst_port_half_load(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load16(r0.cast(), 48);
        0
    }

    #[inline(never)]
    fn sk_dst_port_half_load_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load16(r0.cast(), 48);
        0
    }

    #[inline(never)]
    fn dst_port_half_load_invalid_1(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn dst_port_half_load_invalid_1_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn sk_dst_port_byte_load(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r2 = load8(r0.cast(), 48);
        let _r2 = load8(r0.cast(), 48 + 1);
        0
    }

    #[inline(never)]
    fn sk_dst_port_byte_load_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r2 = load8(r0.cast(), 48);
        let _r2 = load8(r0.cast(), 48 + 1);
        0
    }

    #[inline(never)]
    fn dst_port_byte_load_invalid(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn dst_port_byte_load_invalid_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn dst_port_half_load_invalid_2(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn dst_port_half_load_invalid_2_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn dst_ip6_load_2nd_byte(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load8(r0.cast(), 56 + 1);
        0
    }

    #[inline(never)]
    fn dst_ip6_load_2nd_byte_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load8(r0.cast(), 56 + 1);
        0
    }

    #[inline(never)]
    fn sk_sk_type_narrow_load(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load8(r0.cast(), 8);
        0
    }

    #[inline(never)]
    fn sk_sk_type_narrow_load_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load8(r0.cast(), 8);
        0
    }

    #[inline(never)]
    fn sk_sk_protocol_narrow_load(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load8(r0.cast(), 12);
        0
    }

    #[inline(never)]
    fn sk_sk_protocol_narrow_load_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load8(r0.cast(), 12);
        0
    }

    #[inline(never)]
    fn skb_sk_beyond_last_field_1(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn skb_sk_beyond_last_field_1_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    pending!(
        sk_sk_type_fullsock_field_2,
        sk_sk_type_fullsock_field_2_unprivileged,
        sk_family_non_fullsock_field_2,
        sk_family_non_fullsock_field_2_unprivileged,
        sk_sk_state_narrow_load,
        sk_sk_state_narrow_load_unprivileged,
        port_word_load_backward_compatibility,
        port_word_load_backward_compatibility_unprivileged,
        sk_dst_port_half_load,
        sk_dst_port_half_load_unprivileged,
        sk_dst_port_byte_load,
        sk_dst_port_byte_load_unprivileged,
        dst_ip6_load_2nd_byte,
        dst_ip6_load_2nd_byte_unprivileged,
        sk_sk_type_narrow_load,
        sk_sk_type_narrow_load_unprivileged,
        sk_sk_protocol_narrow_load,
        sk_sk_protocol_narrow_load_unprivileged,
        => [LinuxSafe, XDP]
    );
    breaks!(
        dst_port_half_load_invalid_1,
        dst_port_half_load_invalid_1_unprivileged,
        dst_port_byte_load_invalid,
        dst_port_byte_load_invalid_unprivileged,
        dst_port_half_load_invalid_2,
        dst_port_half_load_invalid_2_unprivileged,
        skb_sk_beyond_last_field_1,
        skb_sk_beyond_last_field_1_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sock.c:505` to `:639`, the loads through the TCP socket
/// `bpf_tcp_sock` answers in a `cgroup/skb` program ("bpf_tcp_sock(skb->sk):
/// no !skb->sk check" to "bpf_tcp_sock(bpf_sk_fullsock(skb->sk)):
/// tp->snd_cwnd"): `bpf_tcp_sock(skb->sk)` before the null check of
/// `skb->sk`; a 4-byte load of `snd_cwnd` (0) before the null check of the
/// answer; past both null checks, a 4-byte load of `snd_cwnd`, an 8-byte
/// load of `bytes_acked` (88) and an 8-byte load at `offsetofend(struct
/// bpf_tcp_sock, bytes_acked)` (96); and a 4-byte load of `snd_cwnd` through
/// `bpf_tcp_sock` of the answer of `bpf_sk_fullsock`. A null answer returns
/// itself (0). `__failure __msg("type=sock_common_or_null
/// expected=sock_common")`, `__failure __msg("invalid mem access
/// 'tcp_sock_or_null'")`, `__success __retval(0)` (twice), `__failure
/// __msg("invalid tcp_sock access")` and `__success __retval(0)`, each with
/// the same verdict for the unprivileged loader: the kernel ends the load of
/// three programs and loads three.
///
/// The unprivileged loader reads as `sk_no_skb_sk_check_2_unprivileged`,
/// `no_null_check_on_ret_2_unprivileged`, `skb_sk_tp_snd_cwnd_1_unprivileged`,
/// `skb_sk_tp_bytes_acked_unprivileged`,
/// `skb_sk_beyond_last_field_2_unprivileged` and
/// `skb_sk_tp_snd_cwnd_2_unprivileged`: the kernel loads
/// `skb_sk_tp_snd_cwnd_1`, `skb_sk_tp_bytes_acked` and `skb_sk_tp_snd_cwnd_2`
/// and ends `sk_no_skb_sk_check_2`, `no_null_check_on_ret_2` and
/// `skb_sk_beyond_last_field_2` for it.
const _: () = {
    #[inline(never)]
    fn sk_no_skb_sk_check_2(context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        let _r0 = bpf_tcp_sock(r1.cast());
        0
    }

    #[inline(never)]
    fn sk_no_skb_sk_check_2_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        let _r0 = bpf_tcp_sock(r1.cast());
        0
    }

    #[inline(never)]
    fn no_null_check_on_ret_2(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1.cast());
        let _r0 = load32(r0.cast(), 0);
        0
    }

    #[inline(never)]
    fn no_null_check_on_ret_2_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1.cast());
        let _r0 = load32(r0.cast(), 0);
        0
    }

    #[inline(never)]
    fn skb_sk_tp_snd_cwnd_1(context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0.cast(), 0);
        0
    }

    #[inline(never)]
    fn skb_sk_tp_snd_cwnd_1_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0.cast(), 0);
        0
    }

    #[inline(never)]
    fn skb_sk_tp_bytes_acked(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load64(r0.cast(), 88);
        0
    }

    #[inline(never)]
    fn skb_sk_tp_bytes_acked_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load64(r0.cast(), 88);
        0
    }

    #[inline(never)]
    fn skb_sk_beyond_last_field_2(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn skb_sk_beyond_last_field_2_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn skb_sk_tp_snd_cwnd_2(context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        let r0 = bpf_tcp_sock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0.cast(), 0);
        0
    }

    #[inline(never)]
    fn skb_sk_tp_snd_cwnd_2_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        let r0 = bpf_tcp_sock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0.cast(), 0);
        0
    }

    pending!(
        skb_sk_tp_snd_cwnd_1,
        skb_sk_tp_snd_cwnd_1_unprivileged,
        skb_sk_tp_bytes_acked,
        skb_sk_tp_bytes_acked_unprivileged,
        skb_sk_tp_snd_cwnd_2,
        skb_sk_tp_snd_cwnd_2_unprivileged,
        => [LinuxSafe, XDP]
    );
    breaks!(
        sk_no_skb_sk_check_2,
        sk_no_skb_sk_check_2_unprivileged,
        no_null_check_on_ret_2,
        no_null_check_on_ret_2_unprivileged,
        skb_sk_beyond_last_field_2,
        skb_sk_beyond_last_field_2_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sock.c:642` to `:704`, "bpf_sk_release(skb->sk)",
/// "bpf_sk_release(bpf_sk_fullsock(skb->sk))" and
/// "bpf_sk_release(bpf_tcp_sock(skb->sk))": a `tc` program hands
/// `bpf_sk_release` the socket of the context past its null check, the
/// answer of `bpf_sk_fullsock` and the answer of `bpf_tcp_sock`, each of
/// which the program holds as a plain pointer; the second and third return 1.
/// `__failure __msg("release helper bpf_sk_release expects referenced
/// PTR_TO_BTF_ID passed to R1")` (three times): the kernel ends the load of the
/// three programs.
const _: () = {
    #[inline(never)]
    fn bpf_sk_release_skb_sk(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if !r1.is_null() {
            bpf_sk_release(r1.cast());
        }
        0
    }

    #[inline(never)]
    fn bpf_sk_fullsock_skb_sk(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        bpf_sk_release(r1.cast());
        1
    }

    #[inline(never)]
    fn bpf_tcp_sock_skb_sk(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        bpf_sk_release(r1.cast());
        1
    }

    breaks!(
        bpf_sk_release_skb_sk,
        bpf_sk_fullsock_skb_sk,
        bpf_tcp_sock_skb_sk,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sock.c:707` to `:794`, "sk_storage_get(map, skb->sk,
/// NULL, 0): value == NULL", "sk_storage_get(map, skb->sk, 1, 1): value ==
/// 1" and "sk_storage_get(map, skb->sk, &stack_value, 1): stack_value": a
/// `tc` program hands `bpf_sk_storage_get` the socket storage map
/// `sk_storage_map` (an 8-byte `struct val`), the full socket past both null
/// checks, and `r3 = 0`, `r3 = 1` or `r3 = r10 - 8` (the 8 bytes stored 0
/// at entry) with `r4 = 0`, `1` and `1`. `__success __retval(0)`,
/// `__failure __msg("R3 type=scalar expected=fp")` and `__success
/// __retval(0)`: the kernel loads the first and the third program and ends
/// the load of the second.
const _: () = {
    /// `struct val` (`progs/verifier_sock.c`, 8 bytes): `cnt` 0, `l` 4.
    #[repr(C)]
    struct Val {
        cnt: i32,
        l: BpfSpinLock,
    }

    static SK_STORAGE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC)
            .value::<Val>();

    #[inline(never)]
    fn sk_null_0_value_null(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168)).cast::<u8>();
        let sk_storage_map = &raw const SK_STORAGE_MAP;
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let r4: u64 = 0;
        let r3: u64 = 0;
        let r2 = r0;
        let r1 = sk_storage_map;
        bpf_sk_storage_get(
            r1.cast(),
            r2.cast(),
            ptr::with_exposed_provenance_mut(offset(r3)),
            r4,
        );
        0
    }

    #[inline(never)]
    fn sk_1_1_value_1(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168)).cast::<u8>();
        let sk_storage_map = &raw const SK_STORAGE_MAP;
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let r4: u64 = 1;
        let r3: u64 = 1;
        let r2 = r0;
        let r1 = sk_storage_map;
        bpf_sk_storage_get(
            r1.cast(),
            r2.cast(),
            ptr::with_exposed_provenance_mut(offset(r3)),
            r4,
        );
        0
    }

    #[inline(never)]
    fn stack_value_1_stack_value(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168)).cast::<u8>();
        let sk_storage_map = &raw const SK_STORAGE_MAP;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2: u64 = 0;
        store64(r10, -8, r2);
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            return 0;
        }
        let r4: u64 = 1;
        let r3 = r10.wrapping_offset(-8);
        let r2 = r0;
        let r1 = sk_storage_map;
        bpf_sk_storage_get(r1.cast(), r2.cast(), r3, r4);
        0
    }

    pending!(
        sk_null_0_value_null,
        stack_value_1_stack_value,
        => [LinuxSafe, XDP]
    );
    breaks!(sk_1_1_value_1 => [LinuxSafe, XDP]);
};

/// `progs/verifier_sock.c:797` to `:930`, the lookups in a socket map:
/// "bpf_map_lookup_elem(smap, &key)" (the socket storage map
/// `sk_storage_map`, `map_type 24`, from a `tc` program, key 0 at `r10 -
/// 4`); "bpf_map_lookup_elem(xskmap, &key); xs->queue_id" (the XDP socket
/// map `map_xskmap`, key 0 at `r10 - 8`, a 4-byte load of `queue_id` (0) of
/// `struct bpf_xdp_sock` past the null check); "bpf_map_lookup_elem(sockmap,
/// &key)" and "bpf_map_lookup_elem(sockhash, &key)" (an `sk_skb` program
/// leaves the socket the lookup acquires unreleased); and
/// "bpf_map_lookup_elem(sockmap, &key); sk->type [fullsock field];
/// bpf_sk_release(sk)" and its `sockhash` form (a 4-byte load of `type` (8)
/// before `bpf_sk_release` of the socket, whose answer the program returns).
/// `__failure __msg("cannot pass map_type 24 into func
/// bpf_map_lookup_elem")`, `__success __retval(0)`, `__failure
/// __msg("Unreleased reference id=2 alloc_insn=6")` (twice) and `__success`
/// (twice): the kernel ends the load of three programs and loads three.
/// The call of `bpf_map_lookup_elem` on `sk_storage_map`, a type that
/// `check_map_func_compatibility` closes to the helper wherever the call
/// stands, reads as [`ended`].
const _: () = {
    /// `struct val` (`progs/verifier_sock.c`, 8 bytes): `cnt` 0, `l` 4.
    #[repr(C)]
    struct Val {
        cnt: i32,
        l: BpfSpinLock,
    }

    static SK_STORAGE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC)
            .value::<Val>();
    static MAP_XSKMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_XSKMAP, 4, 4, 1, 0);
    static MAP_SOCKMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 4, 1, 0);
    static MAP_SOCKHASH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SOCKHASH, 4, 4, 1, 0);

    #[inline(never)]
    fn map_lookup_elem_smap_key(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let sk_storage_map = &raw const SK_STORAGE_MAP;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r1: u64 = 0;
        store32(r10, -4, r1);
        let _r2 = r10.wrapping_offset(-4);
        let _r1 = sk_storage_map;
        ended()
    }

    #[inline(never)]
    fn xskmap_key_xs_queue_id(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let map_xskmap = &raw const MAP_XSKMAP;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store32(r10, -8, r1);
        let r2 = r10.wrapping_offset(-8);
        let r1 = map_xskmap;
        let r0 = bpf_map_lookup_elem(r1.cast(), r2).cast::<XdpSock>();
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0.cast(), 0);
        0
    }

    #[inline(never)]
    fn map_lookup_elem_sockmap_key(
        _context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        let map_sockmap = &raw const MAP_SOCKMAP;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r1: u64 = 0;
        store32(r10, -4, r1);
        let r2 = r10.wrapping_offset(-4);
        let r1 = map_sockmap;
        let _r0 = bpf_map_lookup_elem(r1.cast(), r2);
        0
    }

    #[inline(never)]
    fn map_lookup_elem_sockhash_key(
        _context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        let map_sockhash = &raw const MAP_SOCKHASH;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r1: u64 = 0;
        store32(r10, -4, r1);
        let r2 = r10.wrapping_offset(-4);
        let r1 = map_sockhash;
        let _r0 = bpf_map_lookup_elem(r1.cast(), r2);
        0
    }

    #[inline(never)]
    fn field_bpf_sk_release_sk_1(
        _context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        let map_sockmap = &raw const MAP_SOCKMAP;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r1: u64 = 0;
        store32(r10, -4, r1);
        let r2 = r10.wrapping_offset(-4);
        let r1 = map_sockmap;
        let r0 = bpf_map_lookup_elem(r1.cast(), r2);
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        let _r0 = load32(r0, 8);
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn field_bpf_sk_release_sk_2(
        _context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        let map_sockhash = &raw const MAP_SOCKHASH;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r1: u64 = 0;
        store32(r10, -4, r1);
        let r2 = r10.wrapping_offset(-4);
        let r1 = map_sockhash;
        let r0 = bpf_map_lookup_elem(r1.cast(), r2);
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        let _r0 = load32(r0, 8);
        bpf_sk_release(r1.cast())
    }

    pending!(
        xskmap_key_xs_queue_id,
        field_bpf_sk_release_sk_1,
        field_bpf_sk_release_sk_2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        map_lookup_elem_smap_key,
        map_lookup_elem_sockmap_key,
        map_lookup_elem_sockhash_key,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sock.c:933` to `:990`, "bpf_sk_select_reuseport(ctx,
/// reuseport_array, &key, flags)", "bpf_sk_select_reuseport(ctx, sockmap,
/// &key, flags)" and "bpf_sk_select_reuseport(ctx, sockhash, &key, flags)":
/// an `sk_reuseport` program hands `bpf_sk_select_reuseport` its context,
/// the map `map_reuseport_array`, `map_sockmap` and, as the third program
/// spells it, `map_sockmap` again, the key 0 at `r10 - 4` and `r4 = 0`, and
/// returns the answer. `__success` (three times): the kernel loads the
/// three programs.
const _: () = {
    static MAP_REUSEPORT_ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_REUSEPORT_SOCKARRAY, 4, 8, 1, 0);
    static MAP_SOCKMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 4, 1, 0);

    #[inline(never)]
    fn ctx_reuseport_array_key_flags(
        context: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT,
        >,
    ) -> u64 {
        let map_reuseport_array = &raw const MAP_REUSEPORT_ARRAY;
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r4: u64 = 0;
        let r2: u64 = 0;
        store32(r10, -4, r2);
        let r3 = r10.wrapping_offset(-4);
        let r2 = map_reuseport_array;
        bpf_sk_select_reuseport(context, r2.cast(), r3, r4)
    }

    #[inline(never)]
    fn reuseport_ctx_sockmap_key_flags(
        context: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT,
        >,
    ) -> u64 {
        let map_sockmap = &raw const MAP_SOCKMAP;
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r4: u64 = 0;
        let r2: u64 = 0;
        store32(r10, -4, r2);
        let r3 = r10.wrapping_offset(-4);
        let r2 = map_sockmap;
        bpf_sk_select_reuseport(context, r2.cast(), r3, r4)
    }

    #[inline(never)]
    fn reuseport_ctx_sockhash_key_flags(
        context: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT,
        >,
    ) -> u64 {
        let map_sockmap = &raw const MAP_SOCKMAP;
        let context = ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r4: u64 = 0;
        let r2: u64 = 0;
        store32(r10, -4, r2);
        let r3 = r10.wrapping_offset(-4);
        let r2 = map_sockmap;
        bpf_sk_select_reuseport(context, r2.cast(), r3, r4)
    }

    holds!(
        ctx_reuseport_array_key_flags,
        reuseport_ctx_sockmap_key_flags,
        reuseport_ctx_sockhash_key_flags,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sock.c:993`, `of_bpf_skc_to_helpers` ("mark null check
/// on return value of bpf_skc_to helpers"): past the null check of
/// `skb->sk`, a `tc` program keeps the answer of `bpf_skc_to_tcp_sock` in
/// `r7`, checks the answer of `bpf_skc_to_tcp_request_sock` alone against
/// null, and loads 1 byte at 0 through `r7`. `__failure __msg("invalid mem
/// access")`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn of_bpf_skc_to_helpers(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let r1 = sk.cast::<u8>();
        if r1.is_null() {
            return 0;
        }
        let r6 = r1;
        let r0 = bpf_skc_to_tcp_sock(r1.cast());
        let r7 = r0;
        let r1 = r6;
        let r0 = bpf_skc_to_tcp_request_sock(r1.cast());
        let r8 = r0;
        if r8.is_null() {
            return 0;
        }
        load8(r7, 0)
    }

    breaks!(of_bpf_skc_to_helpers => [LinuxSafe, XDP]);
};

/// `progs/verifier_sock.c:1021` to `:1078`, the context `struct bpf_sock` of
/// a `cgroup/sock` program: "sk->src_ip6[0] [load 1st byte]" (a 2-byte load
/// of `src_ip6[0]` (28) in `cgroup/post_bind4`), "sk->mark [load mark]" (a
/// 2-byte load of `mark` (16) in `cgroup/post_bind4`), "sk->src_ip4 [load
/// src_ip4]" (a 2-byte load of `src_ip4` (24) in `cgroup/post_bind6`) and
/// "sk->src_port [word load]" (a 2-byte load of `src_port` (44) in
/// `cgroup/sock_create`); each keeps the context in `r6` and returns 1.
/// `__failure __msg("invalid bpf_context access off=28 size=2")`,
/// `__msg("... off=16 size=2")`, `__msg("... off=24 size=2")` and
/// `__msg("... off=44 size=2")`: the kernel ends each load at the load,
/// the attach type hiding `src_ip6`, `src_ip4` and `src_port` and `mark`
/// admitting 4-byte loads alone.
const _: () = {
    #[inline(never)]
    fn post_bind4_read_src_ip6(
        _context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET4_POST_BIND,
        >,
    ) -> u64 {
        let _r7 = ended();
        1
    }

    #[inline(never)]
    fn post_bind4_read_mark(
        _context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET4_POST_BIND,
        >,
    ) -> u64 {
        let _r7 = ended();
        1
    }

    #[inline(never)]
    fn post_bind6_read_src_ip4(
        _context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET6_POST_BIND,
        >,
    ) -> u64 {
        let _r7 = ended();
        1
    }

    #[inline(never)]
    fn sock_create_read_src_port(
        _context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET_SOCK_CREATE,
        >,
    ) -> u64 {
        let _r7 = ended();
        1
    }

    breaks!(
        post_bind4_read_src_ip6,
        post_bind4_read_mark,
        post_bind6_read_src_ip4,
        sock_create_read_src_port,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sock.c:1081` to `:1149`, the packet pointers a pulling
/// helper ends: `invalidate_pkt_pointers_from_global_func`, a `tc` program
/// whose 4-byte pointer `p` at the packet start passes the `data_end` check
/// before the global function `skb_pull_data1` calls the global
/// `skb_pull_data2`, which calls `bpf_skb_pull_data(sk, 0)`; its XDP form
/// `invalidate_xdp_pkt_pointers_from_global_func` with `xdp_pull_data1`,
/// `xdp_pull_data2` and the kfunc `bpf_xdp_pull_data`; and
/// `invalidate_xdp_pkt_pointers`, which calls `bpf_xdp_pull_data(x, 0)`
/// itself. Each stores 42 through `p` past the call and returns `TCX_PASS`
/// or `XDP_PASS`, `TCX_DROP` or `XDP_DROP` where the packet ends before `p +
/// 1`. `__failure __msg("invalid mem access")` (three times): the kernel ends
/// the load of the three programs at the store.
const _: () = {
    #[inline(never)]
    fn skb_pull_data2(sk: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>, len: u32) -> i64 {
        global();
        bpf_skb_pull_data(ptr::from_ref(sk).cast::<u8>(), u64::from(len))
            .cast_signed()
    }

    #[inline(never)]
    fn skb_pull_data1(sk: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>, len: u32) -> i64 {
        global();
        skb_pull_data2(sk, len)
    }

    #[inline(never)]
    fn invalidate_pkt_pointers_from_global_func(
        sk: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let p = packet.as_mut_ptr();
        if 4 > packet.len() {
            return 2;
        }
        skb_pull_data1(sk, 0);
        store32(p, 0, 42);
        0
    }

    #[inline(never)]
    fn xdp_pull_data2(x: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>, len: u32) -> i64 {
        global();
        i64::from(
            low32(bpf_xdp_pull_data(
                ptr::from_ref(x).cast::<u8>(),
                u64::from(len),
            ))
            .cast_signed(),
        )
    }

    #[inline(never)]
    fn xdp_pull_data1(x: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>, len: u32) -> i64 {
        global();
        xdp_pull_data2(x, len)
    }

    #[inline(never)]
    fn invalidate_xdp_pkt_pointers_from_global_func(
        x: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
    ) -> u64 {
        let p = packet.as_mut_ptr();
        if 4 > packet.len() {
            return 1;
        }
        xdp_pull_data1(x, 0);
        store32(p, 0, 42);
        2
    }

    #[inline(never)]
    fn invalidate_xdp_pkt_pointers(
        x: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
    ) -> u64 {
        let p = packet.as_mut_ptr();
        if 4 > packet.len() {
            return 1;
        }
        bpf_xdp_pull_data(ptr::from_ref(x).cast::<u8>(), 0);
        store32(p, 0, 42);
        2
    }

    breaks!(
        invalidate_pkt_pointers_from_global_func,
        invalidate_xdp_pkt_pointers_from_global_func,
        invalidate_xdp_pkt_pointers,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sock.c:1151` to `:1211`, the packet pointers a tail call
/// ends: `invalidate_pkt_pointers_by_global_tail_call` calls the global
/// function `tail_call`, `invalidate_pkt_pointers_by_static_tail_call` the
/// static function `static_tail_call` (which keeps `ret = 0` past the call
/// through `barrier_var`), and `invalidate_pkt_pointers_by_tail_call` calls
/// `bpf_tail_call_static(sk, &jmp_table, 0)` itself, each past the
/// `data_end` check of the 4-byte pointer `p` and before the store of 42
/// through it; `jmp_table` is a 1-slot program array. `__failure
/// __msg("invalid mem access")` (twice) and `__success`: the kernel ends the
/// load of the two programs whose tail call stands in a local function and
/// loads the third, whose tail call in the main program either leaves the
/// program or returns to it with the packet unchanged.
const _: () = {
    static JMP_TABLE: BpfMap = BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn tail_call(
        sk: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        jmp_table: &'static BpfMap,
    ) -> i64 {
        global();
        bpf_tail_call(ptr::from_ref(sk).cast::<u8>(), jmp_table, 0);
        0
    }

    #[inline(never)]
    fn static_tail_call(
        sk: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        jmp_table: &'static BpfMap,
    ) -> i64 {
        let ret = 0;
        bpf_tail_call(ptr::from_ref(sk).cast::<u8>(), jmp_table, 0);
        ret
    }

    #[inline(never)]
    fn invalidate_pkt_pointers_by_global_tail_call(
        sk: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let jmp_table = &JMP_TABLE;
        let p = packet.as_mut_ptr();
        if 4 > packet.len() {
            return 2;
        }
        tail_call(sk, jmp_table);
        store32(p, 0, 42);
        0
    }

    #[inline(never)]
    fn invalidate_pkt_pointers_by_static_tail_call(
        sk: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let jmp_table = &JMP_TABLE;
        let p = packet.as_mut_ptr();
        if 4 > packet.len() {
            return 2;
        }
        let _ret = static_tail_call(sk, jmp_table);
        store32(p, 0, 42);
        0
    }

    #[inline(never)]
    fn invalidate_pkt_pointers_by_tail_call(
        sk: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let jmp_table = &raw const JMP_TABLE;
        let p = packet.as_mut_ptr();
        if 4 > packet.len() {
            return 2;
        }
        bpf_tail_call(ptr::from_ref(sk).cast::<u8>(), jmp_table, 0);
        store32(p, 0, 42);
        0
    }

    pending!(invalidate_pkt_pointers_by_tail_call => [LinuxSafe, XDP]);
    breaks!(
        invalidate_pkt_pointers_by_global_tail_call,
        invalidate_pkt_pointers_by_static_tail_call,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sockmap_mutate.c:76` to `:188`, the program types that
/// delete from and update a socket map: `test_sockmap_delete` deletes the
/// key `zero` (the `.bss` global 0) from `sockmap` and from `sockhash`;
/// `test_sockmap_update(sk)` adds a non-null `sk` at `zero` to both with
/// `BPF_ANY` (0); `test_sockmap_lookup_and_update` updates both with the
/// socket a lookup of `zero` in `sockmap` acquires and releases it; and
/// `test_sockmap_mutate(sk)` deletes, then updates. `test_sched_act`
/// (`action`), `test_sched_cls` (`classifier`) and `test_socket_filter`
/// (`socket`) mutate with `skb->sk`, `test_trace_iter` (`iter/sockmap`),
/// `test_sk_lookup` (`sk_lookup`) and `test_sk_reuseport` (`sk_reuseport`)
/// mutate with `ctx->sk`; `test_flow_dissector_delete` and
/// `test_raw_tp_delete` delete; `test_flow_dissector_update` and
/// `test_raw_tp_update` look up and update; `test_sockops_delete` deletes
/// and `test_sockops_update` updates with `ctx->sk` in a `sockops` program,
/// which returns `CG_OK` (1); `test_sockops_update_dedicated` adds the
/// socket of its context through `bpf_sock_map_update` and
/// `bpf_sock_hash_update`; and `test_xdp` deletes, looks up and updates.
/// `__success` for the `iter/sockmap`, `sk_lookup`, `sk_reuseport` and the
/// two `sockops` programs `test_sockops_delete` and
/// `test_sockops_update_dedicated`, and `__failure __msg("cannot update
/// sockmap in this context")` for the other nine: the kernel ends the first
/// delete or update each of the nine reaches.
const _: () = {
    static SOCKMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 4, 1, 0);
    static SOCKHASH: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKHASH, 4, 4, 1, 0);

    #[inline(never)]
    fn test_sched_act(_context: &SkBuff<BPF_PROG_TYPE_SCHED_ACT>) -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn test_sched_cls(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn test_flow_dissector_delete(
        _context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
    ) -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn test_flow_dissector_update(
        _context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
        zero: &i32,
    ) -> u64 {
        let sockmap = &raw const SOCKMAP;
        let key = ptr::from_ref(zero).cast::<u8>();
        let sk = bpf_map_lookup_elem(sockmap, key);
        if !sk.is_null() {
            let _r0 = ended();
            bpf_sk_release(sk.cast());
        }
        0
    }

    #[inline(never)]
    fn test_trace_iter(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
        >,
        zero: &i32,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = nullable_argument::<kernel::Sock>(ctx, 3);
        let sockmap = &raw const SOCKMAP;
        let sockhash = &raw const SOCKHASH;
        let key = ptr::from_ref(zero).cast::<u8>();
        bpf_map_delete_elem(sockmap, key);
        bpf_map_delete_elem(sockhash, key);
        if let Some(sk) = sk {
            bpf_map_update_elem(sockmap, key, sk.as_ptr().cast(), 0);
            bpf_map_update_elem(sockhash, key, sk.as_ptr().cast(), 0);
        }
        0
    }

    #[inline(never)]
    fn test_raw_tp_delete(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn test_raw_tp_update(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        zero: &i32,
    ) -> u64 {
        let sockmap = &raw const SOCKMAP;
        let key = ptr::from_ref(zero).cast::<u8>();
        let sk = bpf_map_lookup_elem(sockmap, key);
        if !sk.is_null() {
            let _r0 = ended();
            bpf_sk_release(sk.cast());
        }
        0
    }

    #[inline(never)]
    fn test_sk_lookup(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        zero: &i32,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<Socket>(load64(ctx, 0)).cast::<u8>();
        let sockmap = &raw const SOCKMAP;
        let sockhash = &raw const SOCKHASH;
        let key = ptr::from_ref(zero).cast::<u8>();
        bpf_map_delete_elem(sockmap, key);
        bpf_map_delete_elem(sockhash, key);
        if !sk.is_null() {
            bpf_map_update_elem(sockmap, key, sk, 0);
            bpf_map_update_elem(sockhash, key, sk, 0);
        }
        0
    }

    #[inline(never)]
    fn test_sk_reuseport(
        context: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT,
        >,
        zero: &i32,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<Socket>(load64(ctx, 40)).cast::<u8>();
        let sockmap = &raw const SOCKMAP;
        let sockhash = &raw const SOCKHASH;
        let key = ptr::from_ref(zero).cast::<u8>();
        bpf_map_delete_elem(sockmap, key);
        bpf_map_delete_elem(sockhash, key);
        if !sk.is_null() {
            bpf_map_update_elem(sockmap, key, sk, 0);
            bpf_map_update_elem(sockhash, key, sk, 0);
        }
        0
    }

    #[inline(never)]
    fn test_socket_filter(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn test_sockops_delete(
        _context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        zero: &i32,
    ) -> u64 {
        let sockmap = &raw const SOCKMAP;
        let sockhash = &raw const SOCKHASH;
        let key = ptr::from_ref(zero).cast::<u8>();
        bpf_map_delete_elem(sockmap, key);
        bpf_map_delete_elem(sockhash, key);
        1
    }

    #[inline(never)]
    fn test_sockops_update(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<Socket>(load64(ctx, 184));
        if !sk.is_null() {
            let _r0 = ended();
        }
        1
    }

    #[inline(never)]
    fn test_sockops_update_dedicated(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        zero: &i32,
    ) -> u64 {
        let sockmap = &raw const SOCKMAP;
        let sockhash = &raw const SOCKHASH;
        let context = ptr::from_ref(context).cast::<u8>();
        let key = ptr::from_ref(zero).cast::<u8>();
        bpf_sock_map_update(context, sockmap, key, 0);
        bpf_sock_hash_update(context, sockhash, key, 0);
        1
    }

    #[inline(never)]
    fn test_xdp(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let _r0 = ended();
        2
    }

    holds!(test_sockops_update_dedicated => [LinuxSafe, XDP]);
    pending!(
        test_trace_iter,
        test_sk_lookup,
        test_sk_reuseport,
        test_sockops_delete,
        => [LinuxSafe, XDP]
    );
    breaks!(
        test_sched_act,
        test_sched_cls,
        test_flow_dissector_delete,
        test_flow_dissector_update,
        test_raw_tp_delete,
        test_raw_tp_update,
        test_socket_filter,
        test_sockops_update,
        test_xdp,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_sockmap_invalid_update.c`, `bpf_sockmap`: a `sockops`
/// program hands `skops->sk`, past its null check, to
/// `bpf_map_update_elem(&map, &key, skops->sk, 0)` on the 1-entry sockmap
/// `map`. "sockmap update in unsafe context" of `prog_tests/sockmap_basic.c`
/// states `ASSERT_NULL(test_sockmap_invalid_update__open_and_load(),
/// "open_and_load")`: the kernel ends the load (`cannot update sockmap in
/// this context`), which reads as [`ended`] at the call.
const _: () = {
    #[inline(never)]
    fn bpf_sockmap(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<Socket>(load64(ctx, 184));
        let _key: u32 = 0;
        if !sk.is_null() {
            ended();
        }
        0
    }

    breaks!(bpf_sockmap => [LinuxSafe, XDP]);
};

/// `progs/test_sk_lookup.c:66` to `:657`, the 23 programs of the object:
/// over the socket map `redir_map` (32 entries), the array map `run_map` (2
/// `int` entries) and the `.rodata` constants `KEY_PROG1` (0), `KEY_PROG2`
/// (1), `PROG_DONE` (1), `KEY_SERVER_A` (0) and `KEY_SERVER_B` (1), the
/// `sk_lookup` programs read `struct bpf_sk_lookup` (`sk` 0, `family` 8,
/// `protocol` 12, `remote_ip4` 16, `remote_ip6` 20, `remote_port` 36,
/// `local_ip4` 40, `local_ip6` 44, `local_port` 60, `ingress_ifindex` 64)
/// and return `SK_PASS` (1) or `SK_DROP` (0), the range the kernel admits;
/// the `sk_reuseport` programs `reuseport_pass`, `reuseport_drop` and
/// `select_sock_b` return any value. `lookup_pass` and `lookup_drop`
/// return their verdict; `check_ifindex` drops for `ingress_ifindex` 1;
/// `redir_port`, `redir_ip4` and `redir_ip6` pass unless `local_port` equals
/// `DST_PORT` (7007) and, for the last two, `family` equals `AF_INET` or
/// `AF_INET6` and `local_ip4` or `local_ip6` equals `DST_IP4` (`IP4(127,
/// 0, 0, 1)`) or `DST_IP6` (`IP6(0xfd000000, 0x0, 0x0, 0x00000001)`), then
/// look up `KEY_SERVER_A` (passing for null), assign the socket, release it
/// and drop where the assignment fails; `select_sock_a` does the same
/// without the checks and `select_sock_a_no_reuseport` drops for null and
/// assigns with `BPF_SK_LOOKUP_F_NO_REUSEPORT` (2); `select_sock_b` returns
/// the verdict of `bpf_sk_select_reuseport(ctx, &redir_map, &key, 0)` on the
/// local key `KEY_SERVER_B`; `sk_assign_eexist`, `sk_assign_replace_flag`,
/// `sk_assign_null` and `sk_assign_esocknosupport` chain assignments of the
/// two sockets and of null (`BPF_SK_LOOKUP_F_REPLACE` 1), check the answers
/// against 0, `-EEXIST` (-17) and `-ESOCKTNOSUPPORT` (-94), print through
/// `bpf_printk` where an answer differs and release the socket they hold at
/// `out`; `access_ctx_sk` reads `ctx->sk` and its `family` (4), `type` (8)
/// and `state` (72, `BPF_TCP_LISTEN` 10) before and after each assignment;
/// `ctx_narrow_access` compares the 1-byte (`LSB`) and 2-byte (`LSW`) loads
/// of `family`, `protocol`, `remote_port`, the 4-byte load of `remote_port`
/// the kernel converts to a 2-byte load, `local_port`, `remote_ip4`,
/// `local_ip4`, `remote_ip6` and `local_ip6` with `SRC_PORT`
/// (`bpf_htons(8008)`), `DST_PORT`, `SRC_IP4` (`IP4(127, 0, 0, 2)`),
/// `DST_IP4`, `SRC_IP6` (`IP6(0xfd000000, 0x0, 0x0, 0x00000002)`) and
/// `DST_IP6` or with zeros, as the source spells each comparison (its last
/// `else` group compares `remote_ip6` twice), and assigns `KEY_SERVER_B`;
/// the six `multi_prog_*` programs write `PROG_DONE` at `KEY_PROG1` or
/// `KEY_PROG2` of `run_map` (`BPF_ANY`), the `redir` ones after
/// `select_server_a`, and return their verdict. A pointer field of the
/// context the program reads again after `bpf_sk_assign` changes it
/// (`ctx->sk`) reads as the 8 bytes of the field at each read, the pointer
/// they hold. `prog_tests/sk_lookup.c` states `ASSERT_OK_PTR(skel,
/// "skel_open_load")` on `test_sk_lookup__open_and_load()`: the kernel loads
/// the 23 programs.
const _: () = {
    static REDIR_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 8, 32, 0);
    static RUN_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 2, 0);

    const SRC_PORT: u16 = 8008_u16.to_be();
    const SRC_IP4: u32 = 0x7f000002_u32.to_be();
    const SRC_IP6: [u32; 4] =
        [0xfd000000_u32.to_be(), 0x0, 0x0, 0x00000002_u32.to_be()];
    const DST_PORT: u16 = 7007;
    const DST_IP4: u32 = 0x7f000001_u32.to_be();
    const DST_IP6: [u32; 4] =
        [0xfd000000_u32.to_be(), 0x0, 0x0, 0x00000001_u32.to_be()];

    #[inline(always)]
    fn ctx_sk(
        ctx: *const BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
    ) -> *const u8 {
        let ctx = ctx.cast::<u8>();
        ptr::with_exposed_provenance(offset(load64(ctx, 0)))
    }

    #[inline(always)]
    fn lookup(redir_map: &'static BpfMap, key: &u32) -> *mut u8 {
        bpf_map_lookup_elem(redir_map, ptr::from_ref(key).cast())
    }

    #[inline(always)]
    fn verdict(err: i64) -> u64 {
        if err != 0 { 0 } else { 1 }
    }

    #[inline(always)]
    fn printk_expected() {
        let fmt = b"sk_assign returned %d, expected %d\n\0";
        bpf_trace_printk(fmt.as_ptr(), 36);
    }

    #[inline(always)]
    fn printk_zero() {
        let fmt = b"sk_assign returned %d, expected 0\n\0";
        bpf_trace_printk(fmt.as_ptr(), 35);
    }

    #[inline(never)]
    fn lookup_pass(
        _context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
    ) -> u64 {
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn lookup_drop(
        _context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
    ) -> u64 {
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn check_ifindex(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
    ) -> u64 {
        let r0 = if load32(ptr::from_ref(context).cast::<u8>(), 64) == 1 {
            0
        } else {
            1
        };
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn reuseport_pass(
        _context: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT,
        >,
    ) -> u64 {
        1
    }

    #[inline(never)]
    fn reuseport_drop(
        _context: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT,
        >,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn redir_port(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_server_a: &u32,
    ) -> u64 {
        let redir_map = &REDIR_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let r0 = 'exit: {
            if load32(ctx, 60) != u64::from(DST_PORT) {
                break 'exit 1;
            }
            let sk = lookup(redir_map, key_server_a);
            if sk.is_null() {
                break 'exit 1;
            }
            let err = bpf_sk_assign(ctx, sk.cast(), 0).cast_signed();
            bpf_sk_release(sk.cast());
            verdict(err)
        };
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn redir_ip4(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_server_a: &u32,
    ) -> u64 {
        let redir_map = &REDIR_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let r0 = 'exit: {
            if load32(ctx, 8) != 2 {
                break 'exit 1;
            }
            if load32(ctx, 60) != u64::from(DST_PORT) {
                break 'exit 1;
            }
            if load32(ctx, 40) != u64::from(DST_IP4) {
                break 'exit 1;
            }
            let sk = lookup(redir_map, key_server_a);
            if sk.is_null() {
                break 'exit 1;
            }
            let err = bpf_sk_assign(ctx, sk.cast(), 0).cast_signed();
            bpf_sk_release(sk.cast());
            verdict(err)
        };
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn redir_ip6(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_server_a: &u32,
    ) -> u64 {
        let redir_map = &REDIR_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let r0 = 'exit: {
            if load32(ctx, 8) != 10 {
                break 'exit 1;
            }
            if load32(ctx, 60) != u64::from(DST_PORT) {
                break 'exit 1;
            }
            if load32(ctx, 44) != u64::from(DST_IP6[0])
                || load32(ctx, 48) != u64::from(DST_IP6[1])
                || load32(ctx, 52) != u64::from(DST_IP6[2])
                || load32(ctx, 56) != u64::from(DST_IP6[3])
            {
                break 'exit 1;
            }
            let sk = lookup(redir_map, key_server_a);
            if sk.is_null() {
                break 'exit 1;
            }
            let err = bpf_sk_assign(ctx, sk.cast(), 0).cast_signed();
            bpf_sk_release(sk.cast());
            verdict(err)
        };
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn select_sock_a(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_server_a: &u32,
    ) -> u64 {
        let redir_map = &REDIR_MAP;
        let sk = lookup(redir_map, key_server_a);
        if sk.is_null() {
            return bounded(1, 0, 1);
        }
        let err =
            bpf_sk_assign(ptr::from_ref(context).cast::<u8>(), sk.cast(), 0)
                .cast_signed();
        bpf_sk_release(sk.cast());
        bounded(verdict(err), 0, 1)
    }

    #[inline(never)]
    fn select_sock_a_no_reuseport(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_server_a: &u32,
    ) -> u64 {
        let redir_map = &REDIR_MAP;
        let sk = lookup(redir_map, key_server_a);
        if sk.is_null() {
            return bounded(0, 0, 1);
        }
        let err =
            bpf_sk_assign(ptr::from_ref(context).cast::<u8>(), sk.cast(), 2)
                .cast_signed();
        bpf_sk_release(sk.cast());
        bounded(verdict(err), 0, 1)
    }

    #[inline(never)]
    fn select_sock_b(
        context: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT,
        >,
        key_server_b: &u32,
    ) -> u64 {
        let redir_map = &raw const REDIR_MAP;
        let mut key: u32 = *key_server_b;
        let err = bpf_sk_select_reuseport(
            ptr::from_ref(context).cast::<u8>(),
            redir_map,
            (&raw mut key).cast(),
            0,
        )
        .cast_signed();
        verdict(err)
    }

    #[inline(never)]
    fn sk_assign_eexist(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_server_a: &u32,
        key_server_b: &u32,
    ) -> u64 {
        let redir_map = &REDIR_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut ret = 0;
        let mut sk = lookup(redir_map, key_server_b);
        'out: {
            if sk.is_null() {
                break 'out;
            }
            if bpf_sk_assign(ctx, sk.cast(), 0).cast_signed() != 0 {
                break 'out;
            }
            bpf_sk_release(sk.cast());
            sk = lookup(redir_map, key_server_a);
            if sk.is_null() {
                break 'out;
            }
            if bpf_sk_assign(ctx, sk.cast(), 0).cast_signed() != -17 {
                printk_expected();
                break 'out;
            }
            ret = 1;
        }
        if !sk.is_null() {
            bpf_sk_release(sk.cast());
        }
        bounded(ret, 0, 1)
    }

    #[inline(never)]
    fn sk_assign_replace_flag(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_server_a: &u32,
        key_server_b: &u32,
    ) -> u64 {
        let redir_map = &REDIR_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut ret = 0;
        let mut sk = lookup(redir_map, key_server_a);
        'out: {
            if sk.is_null() {
                break 'out;
            }
            if bpf_sk_assign(ctx, sk.cast(), 0).cast_signed() != 0 {
                break 'out;
            }
            bpf_sk_release(sk.cast());
            sk = lookup(redir_map, key_server_b);
            if sk.is_null() {
                break 'out;
            }
            if bpf_sk_assign(ctx, sk.cast(), 1).cast_signed() != 0 {
                printk_zero();
                break 'out;
            }
            ret = 1;
        }
        if !sk.is_null() {
            bpf_sk_release(sk.cast());
        }
        bounded(ret, 0, 1)
    }

    #[inline(never)]
    fn sk_assign_null(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_server_b: &u32,
    ) -> u64 {
        let redir_map = &REDIR_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut ret = 0;
        let mut sk: *mut u8 = ptr::null_mut();
        'out: {
            if bpf_sk_assign(ctx, ptr::null(), 0).cast_signed() != 0 {
                printk_zero();
                break 'out;
            }
            sk = lookup(redir_map, key_server_b);
            if sk.is_null() {
                break 'out;
            }
            if bpf_sk_assign(ctx, sk.cast(), 1).cast_signed() != 0 {
                printk_zero();
                break 'out;
            }
            if ctx_sk(ctx.cast()) != sk.cast_const() {
                break 'out;
            }
            if bpf_sk_assign(ctx, ptr::null(), 0).cast_signed() != -17 {
                break 'out;
            }
            if bpf_sk_assign(ctx, ptr::null(), 1).cast_signed() != 0 {
                break 'out;
            }
            if bpf_sk_assign(ctx, sk.cast(), 1).cast_signed() != 0 {
                break 'out;
            }
            ret = 1;
        }
        if !sk.is_null() {
            bpf_sk_release(sk.cast());
        }
        bounded(ret, 0, 1)
    }

    #[inline(never)]
    fn access_ctx_sk(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_server_a: &u32,
        key_server_b: &u32,
    ) -> u64 {
        let redir_map = &REDIR_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut ret = 0;
        let mut sk1: *mut u8 = ptr::null_mut();
        let mut sk2: *mut u8 = ptr::null_mut();
        'out: {
            if !ctx_sk(ctx.cast()).is_null()
                && load32(ctx_sk(ctx.cast()), 4) != 2
            {
                break 'out;
            }
            sk1 = lookup(redir_map, key_server_a);
            if sk1.is_null() {
                break 'out;
            }
            if bpf_sk_assign(ctx, sk1.cast(), 0).cast_signed() != 0 {
                break 'out;
            }
            if ctx_sk(ctx.cast()) != sk1.cast_const() {
                break 'out;
            }
            if load32(ctx_sk(ctx.cast()), 4) != 2
                || load32(ctx_sk(ctx.cast()), 8) != 1
                || load32(ctx_sk(ctx.cast()), 72) != 10
            {
                break 'out;
            }
            if bpf_sk_assign(ctx, ptr::null(), 1).cast_signed() != 0 {
                break 'out;
            }
            if !ctx_sk(ctx.cast()).is_null() {
                break 'out;
            }
            sk2 = lookup(redir_map, key_server_b);
            if sk2.is_null() {
                break 'out;
            }
            if bpf_sk_assign(ctx, sk2.cast(), 1).cast_signed() != 0 {
                break 'out;
            }
            if ctx_sk(ctx.cast()) != sk2.cast_const() {
                break 'out;
            }
            if load32(ctx_sk(ctx.cast()), 4) != 2
                || load32(ctx_sk(ctx.cast()), 8) != 1
                || load32(ctx_sk(ctx.cast()), 72) != 10
            {
                break 'out;
            }
            ret = 1;
        }
        if !sk1.is_null() {
            bpf_sk_release(sk1.cast());
        }
        if !sk2.is_null() {
            bpf_sk_release(sk2.cast());
        }
        bounded(ret, 0, 1)
    }

    #[inline(always)]
    fn lsb(
        ctx: *const BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        field: isize,
        index: isize,
    ) -> u64 {
        load8(ctx.cast(), field + index)
    }

    #[inline(always)]
    fn lsw(
        ctx: *const BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        field: isize,
        index: isize,
    ) -> u64 {
        load16(ctx.cast(), field + 2 * index)
    }

    #[inline(always)]
    fn bytes(
        ctx: *const BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        field: isize,
        value: u32,
    ) -> bool {
        lsb(ctx.cast(), field, 0) == u64::from(value & 0xff)
            && lsb(ctx.cast(), field, 1) == u64::from((value >> 8) & 0xff)
            && lsb(ctx.cast(), field, 2) == u64::from((value >> 16) & 0xff)
            && lsb(ctx.cast(), field, 3) == u64::from((value >> 24) & 0xff)
    }

    #[inline(always)]
    fn words(
        ctx: *const BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        field: isize,
        value: u32,
    ) -> bool {
        lsw(ctx.cast(), field, 0) == u64::from(value & 0xffff)
            && lsw(ctx.cast(), field, 1) == u64::from((value >> 16) & 0xffff)
    }

    #[inline(always)]
    fn bytes6(
        ctx: *const BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        field: isize,
        ip6: [u32; 4],
    ) -> bool {
        let ctx = ctx.cast::<u8>();
        bytes(ctx.cast(), field, ip6[0])
            && bytes(ctx.cast(), field + 4, ip6[1])
            && bytes(ctx.cast(), field + 8, ip6[2])
            && bytes(ctx.cast(), field + 12, ip6[3])
    }

    #[inline(always)]
    fn words6(
        ctx: *const BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        field: isize,
        ip6: [u32; 4],
    ) -> bool {
        let ctx = ctx.cast::<u8>();
        words(ctx.cast(), field, ip6[0])
            && words(ctx.cast(), field + 4, ip6[1])
            && words(ctx.cast(), field + 8, ip6[2])
            && words(ctx.cast(), field + 12, ip6[3])
    }

    #[inline(never)]
    fn ctx_narrow_access(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_server_b: &u32,
    ) -> u64 {
        let redir_map = &REDIR_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let r0 = 'exit: {
            let v4 = load32(ctx, 8) == 2;
            let family: u32 = if v4 { 2 } else { 10 };
            if !bytes(ctx.cast(), 8, family) {
                break 'exit 0;
            }
            if lsw(ctx.cast(), 8, 0) != u64::from(family) {
                break 'exit 0;
            }
            if !bytes(ctx.cast(), 12, 6) {
                break 'exit 0;
            }
            if lsw(ctx.cast(), 12, 0) != 6 {
                break 'exit 0;
            }
            if lsb(ctx.cast(), 36, 0) != u64::from(SRC_PORT & 0xff)
                || lsb(ctx.cast(), 36, 1) != u64::from((SRC_PORT >> 8) & 0xff)
            {
                break 'exit 0;
            }
            if lsw(ctx.cast(), 36, 0) != u64::from(SRC_PORT) {
                break 'exit 0;
            }
            let val_u32 = load32(ctx, 36);
            if val_u32 != u64::from(SRC_PORT) {
                break 'exit 0;
            }
            if !bytes(ctx.cast(), 60, u32::from(DST_PORT)) {
                break 'exit 0;
            }
            if lsw(ctx.cast(), 60, 0) != u64::from(DST_PORT) {
                break 'exit 0;
            }
            if v4 {
                if !bytes(ctx.cast(), 16, SRC_IP4)
                    || !words(ctx.cast(), 16, SRC_IP4)
                {
                    break 'exit 0;
                }
                if !bytes(ctx.cast(), 40, DST_IP4)
                    || !words(ctx.cast(), 40, DST_IP4)
                {
                    break 'exit 0;
                }
            } else {
                if !bytes(ctx.cast(), 16, 0) || !words(ctx.cast(), 16, 0) {
                    break 'exit 0;
                }
                if !bytes(ctx.cast(), 40, 0) || !words(ctx.cast(), 40, 0) {
                    break 'exit 0;
                }
            }
            if v4 {
                if !bytes6(ctx.cast(), 20, [0; 4])
                    || !words6(ctx.cast(), 20, [0; 4])
                {
                    break 'exit 0;
                }
                if !bytes6(ctx.cast(), 44, [0; 4])
                    || !words6(ctx.cast(), 20, [0; 4])
                {
                    break 'exit 0;
                }
            } else {
                if !bytes6(ctx.cast(), 20, SRC_IP6)
                    || !words6(ctx.cast(), 20, SRC_IP6)
                {
                    break 'exit 0;
                }
                if !bytes6(ctx.cast(), 44, DST_IP6)
                    || !words6(ctx.cast(), 44, DST_IP6)
                {
                    break 'exit 0;
                }
            }
            let sk = lookup(redir_map, key_server_b);
            if !sk.is_null() {
                bpf_sk_assign(ctx, sk.cast(), 0);
                bpf_sk_release(sk.cast());
            }
            1
        };
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sk_assign_esocknosupport(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_server_a: &u32,
    ) -> u64 {
        let redir_map = &REDIR_MAP;
        let mut ret = 0;
        let sk = lookup(redir_map, key_server_a);
        'out: {
            if sk.is_null() {
                break 'out;
            }
            if bpf_sk_assign(ptr::from_ref(context).cast::<u8>(), sk.cast(), 0)
                .cast_signed()
                != -94
            {
                printk_expected();
                break 'out;
            }
            ret = 1;
        }
        if !sk.is_null() {
            bpf_sk_release(sk.cast());
        }
        bounded(ret, 0, 1)
    }

    #[inline(always)]
    fn done(run_map: &'static BpfMap, key: &i32, prog_done: &i32) {
        bpf_map_update_elem(
            run_map,
            ptr::from_ref(key).cast(),
            ptr::from_ref(prog_done).cast(),
            0,
        );
    }

    #[inline(always)]
    fn select_server_a(
        ctx: *const BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        redir_map: &'static BpfMap,
        key_server_a: &u32,
    ) -> u64 {
        let ctx = ctx.cast::<u8>();
        let sk = lookup(redir_map, key_server_a);
        if sk.is_null() {
            return 0;
        }
        let err = bpf_sk_assign(ctx, sk.cast(), 0).cast_signed();
        bpf_sk_release(sk.cast());
        verdict(err)
    }

    #[inline(never)]
    fn multi_prog_pass1(
        _context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_prog1: &i32,
        prog_done: &i32,
    ) -> u64 {
        let run_map = &RUN_MAP;
        done(run_map, key_prog1, prog_done);
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn multi_prog_pass2(
        _context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_prog2: &i32,
        prog_done: &i32,
    ) -> u64 {
        let run_map = &RUN_MAP;
        done(run_map, key_prog2, prog_done);
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn multi_prog_drop1(
        _context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_prog1: &i32,
        prog_done: &i32,
    ) -> u64 {
        let run_map = &RUN_MAP;
        done(run_map, key_prog1, prog_done);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn multi_prog_drop2(
        _context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_prog2: &i32,
        prog_done: &i32,
    ) -> u64 {
        let run_map = &RUN_MAP;
        done(run_map, key_prog2, prog_done);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn multi_prog_redir1(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_server_a: &u32,
        key_prog1: &i32,
        prog_done: &i32,
    ) -> u64 {
        let _ =
            select_server_a(ptr::from_ref(context), &REDIR_MAP, key_server_a);
        done(&RUN_MAP, key_prog1, prog_done);
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn multi_prog_redir2(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
        key_server_a: &u32,
        key_prog2: &i32,
        prog_done: &i32,
    ) -> u64 {
        let _ =
            select_server_a(ptr::from_ref(context), &REDIR_MAP, key_server_a);
        done(&RUN_MAP, key_prog2, prog_done);
        bounded(1, 0, 1)
    }

    holds!(
        lookup_pass,
        lookup_drop,
        check_ifindex,
        reuseport_pass,
        reuseport_drop,
        select_sock_b,
        multi_prog_pass1,
        multi_prog_pass2,
        multi_prog_drop1,
        multi_prog_drop2,
        => [LinuxSafe, XDP]
    );
    pending!(
        redir_port,
        redir_ip4,
        redir_ip6,
        select_sock_a,
        select_sock_a_no_reuseport,
        sk_assign_eexist,
        sk_assign_replace_flag,
        sk_assign_null,
        access_ctx_sk,
        ctx_narrow_access,
        sk_assign_esocknosupport,
        multi_prog_redir1,
        multi_prog_redir2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/cgroup_skb_sk_lookup_kern.c:62`, `ingress_lookup`, over the
/// `.bss` global `__u16 g_serv_port`: the `cgroup_skb/ingress` program
/// returns 1 where `skb->protocol` (16) differs from
/// `bpf_htons(ETH_P_IPV6)` (`0x86DD`), where `bpf_skb_load_bytes` of the
/// 40-byte `struct ipv6hdr` at 0 fails, where its `nexthdr` (6) differs from
/// `IPPROTO_TCP` (6), where the load of the 20-byte `struct tcphdr` at 40
/// fails, 0 where `g_serv_port` holds 0, 1 where `tcph.dest` (2) differs
/// from `g_serv_port`, and otherwise `is_allowed_peer_cg`: the inlined
/// `set_tuple` writes the 36 bytes of the frame `struct bpf_sock_tuple
/// tuple` (`saddr` 0 from the `daddr` (24) of the IPv6 header, `daddr` 16
/// from its `saddr` (8), `sport` 32 from `tcph.dest`, `dport` 34 from
/// `tcph.source` (0)), `bpf_sk_lookup_tcp(skb, &tuple, sizeof(tuple.ipv6),
/// BPF_F_CURRENT_NETNS, 0)` answers the peer, 0 for null, and the program
/// compares `bpf_skb_cgroup_id(skb)` with `bpf_sk_cgroup_id(peer_sk)` and
/// `bpf_skb_ancestor_cgroup_id(skb, 2)` with
/// `bpf_sk_ancestor_cgroup_id(peer_sk, 2)`, releases the peer and returns
/// whether both pairs match and are nonzero. `prog_tests/cgroup_skb_sk_lookup.
/// c` states `ASSERT_OK_PTR(skel, "skel_open_load")` on
/// `cgroup_skb_sk_lookup_kern__open_and_load()`: the kernel loads the program.
const _: () = {
    #[inline(always)]
    fn is_allowed_peer_cg(
        skb: *const SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
        ip6h: &[u8; 40],
        tcph: &[u8; 20],
    ) -> u64 {
        let skb = skb.cast::<u8>();
        let mut tuple = MaybeUninit::<[u8; 36]>::uninit();
        let t = tuple.as_mut_ptr().cast::<u8>();
        let ip6 = ip6h.as_ptr();
        for i in 0..4_isize {
            store32(t, 4 * i, load32(ip6, 24 + 4 * i));
            store32(t, 16 + 4 * i, load32(ip6, 8 + 4 * i));
        }
        store16(t, 32, load16(tcph.as_ptr(), 2));
        store16(t, 34, load16(tcph.as_ptr(), 0));
        let peer_sk =
            bpf_sk_lookup_tcp(skb, t, 36, (-1_i64).cast_unsigned(), 0);
        if peer_sk.is_null() {
            return 0;
        }
        let cgid = bpf_skb_cgroup_id(skb);
        let peer_cgid = bpf_sk_cgroup_id(peer_sk.cast());
        let acgid = bpf_skb_ancestor_cgroup_id(skb, 2);
        let peer_acgid = bpf_sk_ancestor_cgroup_id(peer_sk.cast(), 2);
        bpf_sk_release(peer_sk.cast());
        u64::from(
            cgid != 0 && cgid == peer_cgid && acgid != 0 && acgid == peer_acgid,
        )
    }

    #[inline(never)]
    fn ingress_lookup(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
        g_serv_port: &u16,
    ) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        let r0 = 'exit: {
            if load32(skb, 16) != u64::from(0x86DD_u16.to_be()) {
                break 'exit 1;
            }
            let mut ip6h = [0_u8; 40];
            if bpf_skb_load_bytes(skb, 0, ip6h.as_mut_ptr(), 40).cast_signed()
                != 0
            {
                break 'exit 1;
            }
            if load8(ip6h.as_ptr(), 6) != 6 {
                break 'exit 1;
            }
            let mut tcph = [0_u8; 20];
            if bpf_skb_load_bytes(skb, 40, tcph.as_mut_ptr(), 20).cast_signed()
                != 0
            {
                break 'exit 1;
            }
            if *g_serv_port == 0 {
                break 'exit 0;
            }
            if load16(tcph.as_ptr(), 2) != u64::from(*g_serv_port) {
                break 'exit 1;
            }
            is_allowed_peer_cg(ptr::from_ref(context), &ip6h, &tcph)
        };
        bounded(r0, 0, 1)
    }

    pending!(ingress_lookup => [LinuxSafe, XDP]);
};

/// `progs/vrf_socket_lookup.c:62` and `:74`, `tc_socket_lookup` and
/// `xdp_socket_lookup`, over the `.bss` globals `int lookup_status`, `bool
/// test_xdp` and `bool tcp_skc`: each returns `TC_ACT_UNSPEC` (-1) or
/// `XDP_PASS` (2) at once where `test_xdp` holds true for `tc` and false
/// for `xdp`, and otherwise runs `socket_lookup` on the packet first:
/// returns where the 14-byte `struct ethhdr` passes `data_end`, where
/// `h_proto` (12) differs from `bpf_htons(ETH_P_IP)` (`0x0800`), where the
/// 20-byte `struct iphdr` passes `data_end` or where the 12-byte
/// `tuple->ipv4` at `&iph->saddr` (12) passes it; looks the tuple up through
/// `bpf_skc_lookup_tcp` (`tcp_skc`) or `bpf_sk_lookup_tcp` for
/// `IPPROTO_TCP` (6) and `bpf_sk_lookup_udp` for `IPPROTO_UDP` (17) at
/// `protocol` (9), returning for any other protocol; stores 0 into
/// `lookup_status`, and releases a non-null socket and stores 1.
/// `prog_tests/vrf_socket_lookup.c` states `ASSERT_OK_PTR(skel,
/// "vrf_socket_lookup__open_and_load")`: the kernel loads both programs.
const _: () = {
    #[inline(always)]
    fn socket_lookup<C>(
        ctx: *const C,
        data_end: *const u8,
        data: *const u8,
        tcp_skc: &bool,
        lookup_status: &mut i32,
    ) {
        let eth = data;
        if eth.wrapping_add(14) > data_end {
            return;
        }
        if load16(eth, 12) != u64::from(0x0800_u16.to_be()) {
            return;
        }
        let iph = eth.wrapping_add(14);
        if iph.wrapping_add(20) > data_end {
            return;
        }
        let tp = iph.wrapping_add(12);
        let tplen: u32 = 12;
        if tp.wrapping_add(12) > data_end {
            return;
        }
        let netns = (-1_i64).cast_unsigned();
        let sk = match load8(iph, 9) {
            6 => {
                if *tcp_skc {
                    bpf_skc_lookup_tcp(
                        ctx.cast(),
                        tp,
                        u64::from(tplen),
                        netns,
                        0,
                    )
                } else {
                    (bpf_sk_lookup_tcp(
                        ctx.cast(),
                        tp,
                        u64::from(tplen),
                        netns,
                        0,
                    ))
                    .cast()
                }
            }
            17 => bpf_sk_lookup_udp(ctx.cast(), tp, u64::from(tplen), netns, 0)
                .cast(),
            _ => return,
        };
        *lookup_status = 0;
        if !sk.is_null() {
            bpf_sk_release(sk);
            *lookup_status = 1;
        }
    }

    #[inline(never)]
    fn tc_socket_lookup(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        lookup_status: &mut i32,
        test_xdp: &bool,
        tcp_skc: &bool,
    ) -> u64 {
        let unspec = i64::from(-1_i32).cast_unsigned();
        if *test_xdp {
            return unspec;
        }
        let packet = packet.as_ptr_range();
        socket_lookup(
            ptr::from_ref(context),
            packet.end,
            packet.start,
            tcp_skc,
            lookup_status,
        );
        unspec
    }

    #[inline(never)]
    fn xdp_socket_lookup(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        lookup_status: &mut i32,
        test_xdp: &bool,
        tcp_skc: &bool,
    ) -> u64 {
        if !*test_xdp {
            return 2;
        }
        let packet = packet.as_ptr_range();
        socket_lookup(
            ptr::from_ref(context),
            packet.end,
            packet.start,
            tcp_skc,
            lookup_status,
        );
        2
    }

    pending!(tc_socket_lookup, xdp_socket_lookup => [LinuxSafe, XDP]);
};

/// `progs/test_sock_fields.c:125`, `:221` and `:285`,
/// `egress_read_sock_fields`, `ingress_read_sock_fields` and
/// `read_sk_dst_port`, over the array map `linum_map` (3 `__u32` entries),
/// the two `BPF_MAP_TYPE_SK_STORAGE` maps `sk_pkt_out_cnt` and
/// `sk_pkt_out_cnt10` of the 8-byte `struct bpf_spinlock_cnt` (`lock` 0,
/// `cnt` 4), and the `.bss` globals `listen_tp`, `cli_tp`, `srv_tp` (112
/// bytes each), `srv_sa6` (28 bytes, `sin6_port` 2), `listen_sk`, `srv_sk`,
/// `cli_sk` (80 bytes each), `parent_cg_id`, `child_cg_id` and `lsndtime`.
/// `RET_LOG()` stores `__LINE__` into the local `linum`, writes it at
/// `linum_idx` of `linum_map` (`BPF_ANY`) and returns `CG_OK` (1); every
/// exit returns `CG_OK`. The egress program logs a null `skb->sk`; returns
/// for a `family` other than `AF_INET6`, a `src_ip6` other than `::1`
/// (`is_loopback6`) or the `state` `BPF_TCP_LISTEN` (10); picks `srv_sk`
/// and `srv_tp` where `src_port` (44) equals `bpf_ntohs(srv_sa6.sin6_port)`,
/// `cli_sk` and `cli_tp` where the 2-byte `dst_port` (48) equals
/// `srv_sa6.sin6_port`, and returns otherwise; logs a null
/// `bpf_sk_fullsock(sk)`, returns for a `protocol` (12) other than
/// `IPPROTO_TCP`, logs a null `bpf_tcp_sock(sk)`; copies the socket fields
/// (`skcpy`, `bound_dev_if` 0 to `state` 72) and the TCP fields (`tpcpy`,
/// `snd_cwnd` 0 to `sacked_out` 76, `bytes_received` 80, `bytes_acked` 88)
/// into the picked globals; for the server socket takes `ktp =
/// bpf_skc_to_tcp_sock(sk)` (logging null), stores `ktp->lsndtime` (1648 in
/// the x86-64 kernel BTF) into `lsndtime` and `bpf_sk_cgroup_id(ktp)` and
/// `bpf_sk_ancestor_cgroup_id(ktp, 2)` into `child_cg_id` and
/// `parent_cg_id` (logging zero), and takes both storages without creating
/// them; for the client socket takes both with `&cli_cnt_init` (`.cnt =
/// 0xeB9F`) and `BPF_SK_STORAGE_GET_F_CREATE`; logs a null storage; adds 1
/// to `pkt_out_cnt->cnt` and, under `bpf_spin_lock(&pkt_out_cnt10->lock)`,
/// 10 to `pkt_out_cnt10->cnt`. The ingress program logs a null `skb->sk`,
/// returns unless the socket is the IPv6 loopback listener on the server
/// port, logs a null full socket or TCP socket, and copies the fields into
/// `listen_sk` and `listen_tp`. `read_sk_dst_port` logs a null `skb->sk`,
/// returns for a `state` other than `BPF_TCP_SYN_SENT` (2), and logs where
/// the `__noinline` `sk_dst_port__load_word` (the 4-byte load at
/// `dst_port`), `sk_dst_port__load_half` (2 bytes) or
/// `sk_dst_port__load_byte` (`0xca`, `0xfe`) answers false against
/// `bpf_htons(0xcafe)`. `prog_tests/sock_fields.c` states
/// `ASSERT_OK_PTR(skel, "test_sock_fields__open_and_load")`: the kernel
/// loads the three programs.
const _: () = {
    /// `struct bpf_spinlock_cnt` (`progs/test_sock_fields.c`, 8 bytes): `lock`
    /// 0, `cnt` 4.
    #[repr(C)]
    struct BpfSpinlockCnt {
        lock: BpfSpinLock,
        cnt: u32,
    }

    static LINUM_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 3, 0);
    static SK_PKT_OUT_CNT: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC)
            .value::<BpfSpinlockCnt>();
    static SK_PKT_OUT_CNT10: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC)
            .value::<BpfSpinlockCnt>();

    #[inline(always)]
    fn ret_log(linum_map: &'static BpfMap, linum_idx: u32, line: u32) -> u64 {
        let linum: u32 = line;
        bpf_map_update_elem(
            linum_map,
            ptr::from_ref(&linum_idx).cast(),
            ptr::from_ref(&linum).cast(),
            0,
        );
        1
    }

    #[inline(always)]
    fn is_loopback6(sk: *const u8) -> bool {
        load32(sk, 28) == 0
            && load32(sk, 32) == 0
            && load32(sk, 36) == 0
            && load32(sk, 40) == u64::from(1_u32.to_be())
    }

    #[inline(always)]
    fn skcpy(dst: *mut u8, src: *const u8) {
        for off in [
            0, 4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 52, 56, 60, 64, 68,
        ] {
            store32(dst, off, load32(src, off));
        }
        store16(dst, 48, load16(src, 48));
        store32(dst, 72, load32(src, 72));
    }

    #[inline(always)]
    fn tpcpy(dst: *mut u8, src: *const u8) {
        let mut off = 0;
        while off < 80 {
            store32(dst, off, load32(src, off));
            off += 4;
        }
        store64(dst, 80, load64(src, 80));
        store64(dst, 88, load64(src, 88));
    }

    #[inline(never)]
    fn egress_read_sock_fields(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        srv_sa6: &[u8; 28],
        srv_sk: &mut [u8; 80],
        cli_sk: &mut [u8; 80],
        srv_tp: &mut [u8; 112],
        cli_tp: &mut [u8; 112],
        cg_ids: [&mut u64; 2],
        lsndtime: &mut u64,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168)).cast::<u8>();
        let linum_map = &LINUM_MAP;
        let [parent_cg_id, child_cg_id] = cg_ids;
        let mut cli_cnt_init = [0_u8; 8];
        store32(cli_cnt_init.as_mut_ptr(), 4, 0xeB9F);
        let linum_idx: u32 = 0;
        if sk.is_null() {
            return ret_log(linum_map, linum_idx, 138);
        }
        if load32(sk, 4) != 10 || !is_loopback6(sk) || load32(sk, 72) == 10 {
            return 1;
        }
        let sin6_port = low16(load16(srv_sa6.as_ptr(), 2));
        let srv_sk_ptr = srv_sk.as_mut_ptr();
        let (sk_ret, tp_ret) =
            if load32(sk, 44) == u64::from(sin6_port.swap_bytes()) {
                (srv_sk_ptr, srv_tp.as_mut_ptr())
            } else if load16(sk, 48) == u64::from(sin6_port) {
                (cli_sk.as_mut_ptr(), cli_tp.as_mut_ptr())
            } else {
                return 1;
            };
        let sk = bpf_sk_fullsock(sk.cast());
        if sk.is_null() {
            return ret_log(linum_map, linum_idx, 163);
        }
        if load32(sk.cast(), 12) != 6 {
            return 1;
        }
        let tp = bpf_tcp_sock(sk.cast());
        if tp.is_null() {
            return ret_log(linum_map, linum_idx, 171);
        }
        skcpy(sk_ret, sk.cast());
        tpcpy(tp_ret, tp.cast());
        let pkt_out_cnt;
        let pkt_out_cnt10;
        if sk_ret == srv_sk_ptr {
            let ktp = bpf_skc_to_tcp_sock(sk.cast());
            if ktp.is_null() {
                return ret_log(linum_map, linum_idx, 180);
            }
            let mut ktp_lsndtime = 0_u32;
            bpf_probe_read_kernel(
                (&raw mut ktp_lsndtime).cast(),
                4,
                field_of(
                    ktp.cast::<kernel::TcpSock>(),
                    field!(TcpSock, lsndtime),
                ),
            );
            *lsndtime = u64::from(ktp_lsndtime);
            *child_cg_id = bpf_sk_cgroup_id(ktp.cast());
            if *child_cg_id == 0 {
                return ret_log(linum_map, linum_idx, 186);
            }
            *parent_cg_id = bpf_sk_ancestor_cgroup_id(ktp.cast(), 2);
            if *parent_cg_id == 0 {
                return ret_log(linum_map, linum_idx, 190);
            }
            pkt_out_cnt = bpf_sk_storage_get(
                &raw const SK_PKT_OUT_CNT,
                ktp.cast(),
                ptr::null_mut(),
                0,
            );
            pkt_out_cnt10 = bpf_sk_storage_get(
                &raw const SK_PKT_OUT_CNT10,
                ktp.cast(),
                ptr::null_mut(),
                0,
            );
        } else {
            pkt_out_cnt = bpf_sk_storage_get(
                &raw const SK_PKT_OUT_CNT,
                sk.cast(),
                cli_cnt_init.as_mut_ptr(),
                1,
            );
            pkt_out_cnt10 = bpf_sk_storage_get(
                &raw const SK_PKT_OUT_CNT10,
                sk.cast(),
                cli_cnt_init.as_mut_ptr(),
                1,
            );
        }
        if pkt_out_cnt.is_null() || pkt_out_cnt10.is_null() {
            return ret_log(linum_map, linum_idx, 206);
        }
        store32(
            pkt_out_cnt,
            4,
            u64::from(low32(load32(pkt_out_cnt, 4)).wrapping_add(1)),
        );
        bpf_spin_lock(pkt_out_cnt10);
        store32(
            pkt_out_cnt10,
            4,
            u64::from(low32(load32(pkt_out_cnt10, 4)).wrapping_add(10)),
        );
        bpf_spin_unlock(pkt_out_cnt10);
        1
    }

    #[inline(never)]
    fn ingress_read_sock_fields(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
        srv_sa6: &[u8; 28],
        listen_sk: &mut [u8; 80],
        listen_tp: &mut [u8; 112],
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168)).cast::<u8>();
        let linum_map = &LINUM_MAP;
        let linum_idx: u32 = 1;
        if sk.is_null() {
            return ret_log(linum_map, linum_idx, 231);
        }
        let sin6_port = low16(load16(srv_sa6.as_ptr(), 2));
        if load32(sk, 4) != 10
            || !is_loopback6(sk)
            || load32(sk, 44) != u64::from(sin6_port.swap_bytes())
        {
            return 1;
        }
        if load32(sk, 72) != 10 {
            return 1;
        }
        let sk = bpf_sk_fullsock(sk.cast());
        if sk.is_null() {
            return ret_log(linum_map, linum_idx, 245);
        }
        let tp = bpf_tcp_sock(sk.cast());
        if tp.is_null() {
            return ret_log(linum_map, linum_idx, 249);
        }
        skcpy(listen_sk.as_mut_ptr(), sk.cast());
        tpcpy(listen_tp.as_mut_ptr(), tp.cast());
        1
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn sk_dst_port__load_word(sk: *const SockCommon) -> bool {
        let sk = sk.cast::<u8>();
        load32(sk, 48) == u64::from(0xcafe_u16.to_be())
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn sk_dst_port__load_half(sk: *const SockCommon) -> bool {
        let sk = sk.cast::<u8>();
        load16(sk, 48) == u64::from(0xcafe_u16.to_be())
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn sk_dst_port__load_byte(sk: *const SockCommon) -> bool {
        let sk = sk.cast::<u8>();
        load8(sk, 48) == 0xca && load8(sk, 49) == 0xfe
    }

    #[inline(never)]
    fn read_sk_dst_port(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(ctx, 168));
        let linum_map = &LINUM_MAP;
        let linum_idx: u32 = 2;
        if sk.is_null() {
            return ret_log(linum_map, linum_idx, 294);
        }
        if load32(sk.cast(), 72) != 2 {
            return 1;
        }
        if !sk_dst_port__load_word(sk) {
            return ret_log(linum_map, linum_idx, 301);
        }
        if !sk_dst_port__load_half(sk) {
            return ret_log(linum_map, linum_idx, 303);
        }
        if !sk_dst_port__load_byte(sk) {
            return ret_log(linum_map, linum_idx, 305);
        }
        1
    }

    pending!(
        egress_read_sock_fields,
        ingress_read_sock_fields,
        read_sk_dst_port,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_select_reuseport_kern.c:63`, `_select_by_skb_data`, over the
/// array of maps `outer_map`, the array maps `result_map` (`NR_RESULTS` 6
/// entries), `tmp_index_ovr_map`, `linum_map` and `data_check_map` (one
/// entry each, the last of the 52-byte `struct data_check`: `ip_protocol` 0,
/// `skb_addrs` 4 to 36, `skb_ports` 36, `eth_protocol` 40, `bind_inany` 42,
/// `len` 44, `hash` 48): the `sk_reuseport` program zeroes `data_check`,
/// copies `len` (16), `eth_protocol` (20), `ip_protocol` (24), `hash` (32)
/// and `bind_inany` (28) of `struct sk_reuseport_md` into it, and reads the
/// source and destination addresses through `bpf_skb_load_bytes_relative`
/// (`offsetof(struct iphdr, saddr)` 12 and 8 bytes for `ETH_P_IP`,
/// `offsetof(struct ipv6hdr, saddr)` 8 and 32 bytes otherwise,
/// `BPF_HDR_START_NET` 1). `GOTO_DONE(_result)` sets `result` and `linum =
/// __LINE__` and goes to `done`: `DROP_MISC` (3) at a failed read, at a TCP
/// or UDP header past `data_end`, at a failed `bpf_skb_load_bytes` of the
/// 8-byte `struct cmd` (`reuseport_index` 0, `pass_on_failure` 4) and for a
/// protocol other than TCP and UDP; `DROP_ERR_SKB_DATA` (1) where `(th->doff
/// << 2) + sizeof(*cmd)` or `sizeof(struct udphdr) + sizeof(*cmd)` passes
/// `len`. A TCP packet copies `source` and `dest` into `skb_ports`, returns
/// `SK_PASS` (1) at once for `fin`, and reads `cmd` into the local
/// `cmd_copy` at `th->doff << 2`; a UDP packet copies its ports and reads
/// `cmd` from the packet at 8 where it fits before `data_end` and into
/// `cmd_copy` otherwise. The program takes the inner map at the key 0 of
/// `outer_map` (`DROP_ERR_INNER_MAP` (0) for null), takes `index` from
/// `cmd->reuseport_index` or from a `tmp_index_ovr_map` value other than -1
/// (which it resets to -1, `DROP_MISC` for a null value), and answers `PASS`
/// (4) where `bpf_sk_select_reuseport(reuse_md, reuseport_array.cast(), &index,
/// flags)` succeeds, `PASS_ERR_SK_SELECT_REUSEPORT` (5) where it fails with
/// `cmd->pass_on_failure` set and `DROP_ERR_SK_SELECT_REUSEPORT` (2)
/// otherwise. At `done` it returns `SK_DROP` where the `result_map` value
/// at `result` answers null, writes `linum` and `data_check` at the key 0 of
/// their maps (`BPF_ANY`), adds 1 to the value, and returns `SK_DROP` for a
/// result below `PASS` and `SK_PASS` otherwise. `prog_tests/select_reuseport.c`
/// fails the run (`RET_ERR(err, "load bpf_object", ...)`) where
/// `bpf_object__load` fails: the kernel loads the program. `test_map_type`
/// loads it once per type of the inner `reuseport_array` (32 entries of
/// 4-byte keys and values): `BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`,
/// `BPF_MAP_TYPE_SOCKMAP` and `BPF_MAP_TYPE_SOCKHASH`, one block each.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro select_by_skb_data($($inner:ident),+) {
        $(const _: () = {
            static REUSEPORT_ARRAY: BpfMap = BpfMap::new($inner, 4, 4, 32, 0);
            static OUTER_MAP: BpfMap =
                BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
                    .inner(&REUSEPORT_ARRAY);
            static RESULT_MAP: BpfMap =
                BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 6, 0);
            static TMP_INDEX_OVR_MAP: BpfMap =
                BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
            static LINUM_MAP: BpfMap =
                BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
            static DATA_CHECK_MAP: BpfMap =
                BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 52, 1, 0);

            #[inline(never)]
            fn _select_by_skb_data(
                context: &SkReuseportMd<
                    BPF_PROG_TYPE_SK_REUSEPORT,
                    BPF_SK_REUSEPORT_SELECT,
                >,
                packet: &[u8],
            ) -> u64 {
                let reuse_md = ptr::from_ref(context).cast::<u8>();
                let index_zero: u32 = 0;
                let mut index: u32;
                let flags: u64 = 0;
                let mut data_check = [0_u8; 52];
                let dc = data_check.as_mut_ptr();
                let mut cmd_copy = [0_u8; 8];
                let range = packet.as_ptr_range();
                let data = range.start;
                let data_end = range.end;
                let zero = ptr::from_ref(&index_zero).cast::<u8>();
                store32(dc, 44, load32(reuse_md, 16));
                store16(dc, 40, load32(reuse_md, 20));
                store32(dc, 0, load32(reuse_md, 24));
                store32(dc, 48, load32(reuse_md, 32));
                store8(dc, 42, load32(reuse_md, 28));
                let (result, linum): (u32, u32) = 'done: {
                    if load16(dc, 40) == u64::from(0x0800_u16.to_be()) {
                        if bpf_skb_load_bytes_relative(
                            reuse_md,
                            12,
                            dc.wrapping_add(4),
                            8,
                            1,
                        )
                        .cast_signed()
                            != 0
                        {
                            break 'done (3, 87);
                        }
                    } else if bpf_skb_load_bytes_relative(
                        reuse_md,
                        8,
                        dc.wrapping_add(4),
                        32,
                        1,
                    )
                    .cast_signed()
                        != 0
                    {
                        break 'done (3, 93);
                    }
                    let cmd: *const u8;
                    let ip_protocol = load32(dc, 0);
                    if ip_protocol == 6 {
                        let th = data;
                        if th.wrapping_add(20) > data_end {
                            break 'done (3, 108);
                        }
                        store16(dc, 36, load16(th, 0));
                        store16(dc, 38, load16(th, 2));
                        let bits = load16(th, 12);
                        if (bits >> 8) & 1 != 0 {
                            return 1;
                        }
                        let doff = (bits >> 4) & 0xf;
                        if (doff << 2) + 8 > load32(dc, 44) {
                            break 'done (1, 120);
                        }
                        if bpf_skb_load_bytes(
                            reuse_md,
                            u64::from(low32(doff << 2)),
                            cmd_copy.as_mut_ptr(),
                            8,
                        )
                        .cast_signed()
                            != 0
                        {
                            break 'done (3, 123);
                        }
                        cmd = cmd_copy.as_ptr();
                    } else if ip_protocol == 17 {
                        let uh = data;
                        if uh.wrapping_add(8) > data_end {
                            break 'done (3, 129);
                        }
                        store16(dc, 36, load16(uh, 0));
                        store16(dc, 38, load16(uh, 2));
                        if 8 + 8 > load32(dc, 44) {
                            break 'done (1, 135);
                        }
                        if data.wrapping_add(8 + 8) > data_end {
                            if bpf_skb_load_bytes(
                                reuse_md,
                                8,
                                cmd_copy.as_mut_ptr(),
                                8,
                            )
                            .cast_signed()
                                != 0
                            {
                                break 'done (3, 139);
                            }
                            cmd = cmd_copy.as_ptr();
                        } else {
                            cmd = data.wrapping_add(8);
                        }
                    } else {
                        break 'done (3, 145);
                    }
                    let reuseport_array =
                        bpf_map_lookup_elem(&raw const OUTER_MAP, zero);
                    if reuseport_array.is_null() {
                        break 'done (0, 150);
                    }
                    index = low32(load32(cmd, 0));
                    let index_ovr =
                        bpf_map_lookup_elem(&raw const TMP_INDEX_OVR_MAP, zero);
                    if index_ovr.is_null() {
                        break 'done (3, 155);
                    }
                    if low32(load32(index_ovr, 0)).cast_signed() != -1 {
                        index = low32(load32(index_ovr, 0));
                        store32(
                            index_ovr,
                            0,
                            u64::from((-1_i32).cast_unsigned()),
                        );
                    }
                    let err = bpf_sk_select_reuseport(
                        reuse_md,
                        reuseport_array.cast(),
                        (&raw mut index).cast(),
                        flags,
                    )
                    .cast_signed();
                    if err == 0 {
                        break 'done (4, 164);
                    }
                    if load32(cmd, 4) != 0 {
                        break 'done (5, 167);
                    }
                    (2, 169)
                };
                let result_cnt = bpf_map_lookup_elem(
                    &raw const RESULT_MAP,
                    ptr::from_ref(&result).cast(),
                );
                if result_cnt.is_null() {
                    return 0;
                }
                bpf_map_update_elem(
                    &raw const LINUM_MAP,
                    zero,
                    ptr::from_ref(&linum).cast(),
                    0,
                );
                bpf_map_update_elem(
                    &raw const DATA_CHECK_MAP,
                    zero,
                    data_check.as_ptr(),
                    0,
                );
                store32(
                    result_cnt,
                    0,
                    u64::from(low32(load32(result_cnt, 0)).wrapping_add(1)),
                );
                if result < 4 { 0 } else { 1 }
            }

            pending!(_select_by_skb_data => [LinuxSafe, XDP]);
        };)+
    }

    select_by_skb_data!(
        BPF_MAP_TYPE_REUSEPORT_SOCKARRAY,
        BPF_MAP_TYPE_SOCKMAP,
        BPF_MAP_TYPE_SOCKHASH
    );
};

/// `progs/test_migrate_reuseport.c:45` and `:98`, `drop_ack` and
/// `migrate_reuseport`, over the reuseport array `reuseport_map`, the hash
/// map `migrate_map` (`__u64` cookie to `int`), the `.bss` counters
/// `migrated_at_close`, `migrated_at_close_fastopen`,
/// `migrated_at_send_synack`, `migrated_at_recv_ack` and `__be16
/// server_port`: the `xdp` program passes (`XDP_PASS` 2) where the Ethernet
/// header passes `data_end`, for an `h_proto` other than `ETH_P_IP` and
/// `ETH_P_IPV6`, where the IP header passes `data_end` or carries a protocol
/// other than `IPPROTO_TCP`, where the TCP header (at `ip->ihl * 4` of the
/// IPv4 header or 40 bytes past the IPv6 header) passes `data_end` or its
/// `dest` (2) differs from `server_port`, and returns `XDP_DROP` (1) for an
/// `ack` (bit 12 of the 2 bytes at 12) without `syn` (bit 9);
/// `migrate_reuseport` returns `SK_PASS` for a null `migrating_sk` (40),
/// reads its `state` (72), takes `bpf_get_socket_cookie(reuse_md->sk)` (48),
/// returns `SK_DROP` where `migrate_map` answers null for the cookie,
/// `SK_PASS` where `bpf_sk_select_reuseport(reuse_md, &reuseport_map, key,
/// flags)` fails, and adds 1 to `migrated_at_close` for
/// `BPF_TCP_ESTABLISHED` (1), `migrated_at_close_fastopen` for
/// `BPF_TCP_SYN_RECV` (3), and `migrated_at_send_synack` or
/// `migrated_at_recv_ack` for `BPF_TCP_NEW_SYN_RECV` (12) as `reuse_md->len`
/// (16) reads 0 or not, returning `SK_PASS`.
/// `prog_tests/migrate_reuseport.c` states `ASSERT_OK_PTR(skel,
/// "open_and_load")` on `test_migrate_reuseport__open_and_load()`: the
/// kernel loads both programs.
const _: () = {
    static REUSEPORT_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_REUSEPORT_SOCKARRAY, 4, 8, 256, 0);
    static MIGRATE_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 4, 256, 0);

    #[inline(never)]
    fn drop_ack(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
        server_port: &u16,
    ) -> u64 {
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        let eth = data;
        'pass: {
            if eth.wrapping_add(14) > data_end {
                break 'pass;
            }
            let tcp = match low16(load16(eth, 12)).swap_bytes() {
                0x0800 => {
                    let ip = eth.wrapping_add(14);
                    if ip.wrapping_add(20) > data_end {
                        break 'pass;
                    }
                    if load8(ip, 9) != 6 {
                        break 'pass;
                    }
                    ip.wrapping_add(offset((load8(ip, 0) & 0xf) * 4))
                }
                0x86DD => {
                    let ipv6 = eth.wrapping_add(14);
                    if ipv6.wrapping_add(40) > data_end {
                        break 'pass;
                    }
                    if load8(ipv6, 6) != 6 {
                        break 'pass;
                    }
                    ipv6.wrapping_add(40)
                }
                _ => break 'pass,
            };
            if tcp.wrapping_add(20) > data_end {
                break 'pass;
            }
            if load16(tcp, 2) != u64::from(*server_port) {
                break 'pass;
            }
            let bits = load16(tcp, 12);
            if (bits >> 9) & 1 == 0 && (bits >> 12) & 1 != 0 {
                return 1;
            }
        }
        2
    }

    #[inline(never)]
    fn migrate_reuseport(
        context: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT_OR_MIGRATE,
        >,
        counters: [&AtomicI32; 4],
    ) -> u64 {
        let reuseport_map = &raw const REUSEPORT_MAP;
        let migrate_map = &raw const MIGRATE_MAP;
        let [
            migrated_at_close,
            migrated_at_close_fastopen,
            migrated_at_send_synack,
            migrated_at_recv_ack,
        ] = counters;
        let reuse_md = ptr::from_ref(context).cast::<u8>();
        let migrating_sk =
            kernel_pointer::<SockCommon>(load64(reuse_md, 48)).cast::<u8>();
        let sk = kernel_pointer::<Socket>(load64(reuse_md, 40));
        let flags: u64 = 0;
        if migrating_sk.is_null() {
            return 1;
        }
        let state = load32(migrating_sk, 72);
        let cookie = bpf_get_socket_cookie(sk.cast());
        let key =
            bpf_map_lookup_elem(migrate_map, ptr::from_ref(&cookie).cast());
        if key.is_null() {
            return 0;
        }
        if bpf_sk_select_reuseport(reuse_md, reuseport_map, key, flags)
            .cast_signed()
            != 0
        {
            return 1;
        }
        match state {
            1 => {
                migrated_at_close.fetch_add(1, Relaxed);
            }
            3 => {
                migrated_at_close_fastopen.fetch_add(1, Relaxed);
            }
            12 => {
                if load32(reuse_md, 16) == 0 {
                    migrated_at_send_synack.fetch_add(1, Relaxed);
                } else {
                    migrated_at_recv_ack.fetch_add(1, Relaxed);
                }
            }
            _ => {}
        }
        1
    }

    pending!(drop_ack, migrate_reuseport => [LinuxSafe, XDP]);
};

/// `progs/test_sk_assign.c:181`, `bpf_sk_assign_test`, as
/// `progs/test_sk_assign.c` (the iproute2 `maps` section) and
/// `progs/test_sk_assign_libbpf.c` (`IPROUTE2_HAVE_LIBBPF`, the `.maps`
/// section) compile it, over the socket map `server_map` (one entry): the
/// inlined `get_tuple` answers null where the Ethernet header passes
/// `data_end`, takes the tuple at `saddr` of an IPv4 header (null where it
/// passes `data_end` or `ihl` differs from 5) or of an IPv6 header (null
/// where it passes `data_end`), answers `data` itself for another
/// `h_proto`, null for a protocol other than TCP and UDP, and sets `*tcp`;
/// the program returns `TC_ACT_SHOT` (2) for null, and runs `handle_tcp` or
/// `handle_udp` with `tuple_len` 12 or 36: each returns `TC_ACT_SHOT` where
/// the tuple passes `skb->data_end`, looks up the tuple
/// (`bpf_skc_lookup_tcp`, or `bpf_sk_lookup_udp`, `BPF_F_CURRENT_NETNS`),
/// keeps a found socket (for TCP one whose `state` differs from
/// `BPF_TCP_LISTEN`, releasing a listener), returns `TC_ACT_OK` (0) where
/// the `dport` of the tuple differs from `bpf_htons(4321)`, takes the
/// socket at the key 0 of `server_map` (`TC_ACT_SHOT` for null, and for a
/// TCP socket whose `state` differs from `BPF_TCP_LISTEN` after releasing
/// it), and returns `bpf_sk_assign(skb, sk, 0)` after releasing the socket;
/// the program returns `TC_ACT_OK` for 0 and `TC_ACT_SHOT` otherwise.
/// `prog_tests/sk_assign.c` states `CHECK(system(tc_cmd), "BPF load
/// failed;", ...)` on the `tc filter add ... bpf direct-action
/// object-file` of either object: the kernel loads the program.
const _: () = {
    static SERVER_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 8, 1, 0);

    #[inline(always)]
    fn get_tuple(packet: &[u8], ipv4: &mut bool, tcp: &mut bool) -> *const u8 {
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let eth = data;
        if eth.wrapping_add(14) > data_end {
            return ptr::null();
        }
        let proto;
        let result;
        let h_proto = load16(eth, 12);
        if h_proto == u64::from(0x0800_u16.to_be()) {
            let iph = data.wrapping_add(14);
            if iph.wrapping_add(20) > data_end {
                return ptr::null();
            }
            if load8(iph, 0) & 0xf != 5 {
                return ptr::null();
            }
            let _ihl_len = (load8(iph, 0) & 0xf) * 4;
            proto = load8(iph, 9);
            *ipv4 = true;
            result = iph.wrapping_add(12);
        } else if h_proto == u64::from(0x86DD_u16.to_be()) {
            let ip6h = data.wrapping_add(14);
            if ip6h.wrapping_add(40) > data_end {
                return ptr::null();
            }
            proto = load8(ip6h, 6);
            *ipv4 = false;
            result = ip6h.wrapping_add(8);
        } else {
            return data;
        }
        if proto != 6 && proto != 17 {
            return ptr::null();
        }
        *tcp = proto == 6;
        result
    }

    #[inline(always)]
    fn assign(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        sk: *const SockCommon,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let ret = bpf_sk_assign(skb, sk.cast(), 0).cast_signed();
        bpf_sk_release(sk.cast());
        low32(ret.cast_unsigned()).cast_signed()
    }

    #[inline(always)]
    fn handle_udp(
        context: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        data_end: *const u8,
        tuple: *const u8,
        ipv4: bool,
        server_map: &'static BpfMap,
    ) -> i32 {
        let skb = context.cast::<u8>();
        let zero: i32 = 0;
        let tuple_len: u32 = if ipv4 { 12 } else { 36 };
        if tuple.wrapping_add(offset(u64::from(tuple_len))) > data_end {
            return 2;
        }
        let mut sk = bpf_sk_lookup_udp(
            skb,
            tuple,
            u64::from(tuple_len),
            (-1_i64).cast_unsigned(),
            0,
        );
        if sk.is_null() {
            let dport = if ipv4 {
                load16(tuple, 10)
            } else {
                load16(tuple, 34)
            };
            if dport != u64::from(4321_u16.to_be()) {
                return 0;
            }
            sk = (bpf_map_lookup_elem(server_map, ptr::from_ref(&zero).cast()))
                .cast();
            if sk.is_null() {
                return 2;
            }
        }
        assign(context, sk.cast())
    }

    #[inline(always)]
    fn handle_tcp(
        context: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        data_end: *const u8,
        tuple: *const u8,
        ipv4: bool,
        server_map: &'static BpfMap,
    ) -> i32 {
        let skb = context.cast::<u8>();
        let zero: i32 = 0;
        let tuple_len: u32 = if ipv4 { 12 } else { 36 };
        if tuple.wrapping_add(offset(u64::from(tuple_len))) > data_end {
            return 2;
        }
        let sk = bpf_skc_lookup_tcp(
            skb,
            tuple,
            u64::from(tuple_len),
            (-1_i64).cast_unsigned(),
            0,
        );
        if !sk.is_null() {
            if load32(sk.cast(), 72) != 10 {
                return assign(context, sk.cast());
            }
            bpf_sk_release(sk);
        }
        let dport = if ipv4 {
            load16(tuple, 10)
        } else {
            load16(tuple, 34)
        };
        if dport != u64::from(4321_u16.to_be()) {
            return 0;
        }
        let sk = bpf_map_lookup_elem(server_map, ptr::from_ref(&zero).cast());
        if sk.is_null() {
            return 2;
        }
        if load32(sk, 72) != 10 {
            bpf_sk_release(sk.cast());
            return 2;
        }
        assign(context, sk.cast())
    }

    #[inline(never)]
    fn bpf_sk_assign_test(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let server_map = &SERVER_MAP;
        let context = ptr::from_ref(context);
        let mut ipv4 = false;
        let mut tcp = false;
        let tuple = get_tuple(packet, &mut ipv4, &mut tcp);
        if tuple.is_null() {
            return 2;
        }
        let data_end = packet.as_ptr_range().end;
        let ret = if tcp {
            handle_tcp(context, data_end, tuple, ipv4, server_map)
        } else {
            handle_udp(context, data_end, tuple, ipv4, server_map)
        };
        if ret == 0 { 0 } else { 2 }
    }

    pending!(bpf_sk_assign_test => [LinuxSafe, XDP]);
};

/// `progs/test_assign_reuse.c:31`, `:52` and `:96`, `reuse_accept`,
/// `reuse_drop` and `tc_main`, over the `.bss` globals `sk_cookie_seen`,
/// `reuseport_executed` (`__u64`) and the 20-byte union `headers` (`struct
/// tcphdr`, `struct udphdr`), the `.rodata` `__u16 dest_port` the loader
/// freezes at `PORT` (4443), and the socket map `sk_map`: `reuse_accept`
/// adds 1 to `reuseport_executed`, returns `SK_DROP` where the 20-byte TCP
/// or 8-byte UDP header at `ctx->data` passes `ctx->data_end` or differs
/// from `headers` (`__builtin_memcmp`) and for another `ip_protocol`, and
/// stores `bpf_get_socket_cookie(ctx->sk)` into `sk_cookie_seen`, returning
/// `SK_PASS`; `reuse_drop` adds 1, zeroes the cookie and returns `SK_DROP`;
/// `tc_main` returns `TC_ACT_SHOT` where the Ethernet or IP header passes
/// `data_end` and for a protocol other than TCP and UDP, and otherwise the
/// `bool` of the static `maybe_assign_tcp` or `maybe_assign_udp` on the
/// header past the IP header: each answers `TC_ACT_SHOT` (true) where the
/// header passes `skb->data_end`, `TC_ACT_OK` (false) for a TCP header
/// without `syn` or with `ack` or a `dest` other than `bpf_htons(dest_port)`,
/// and otherwise copies the header into `headers` and answers `assign_sk`:
/// `TC_ACT_SHOT` where the key 0 of `sk_map` answers null, and after
/// `bpf_sk_assign(skb, sk, 0)` and the release `TC_ACT_SHOT` or `TC_ACT_OK`
/// as the assignment fails or succeeds. `prog_tests/assign_reuse.c` states
/// `ASSERT_OK(ret, "skel_load")` on `test_assign_reuse__load(skel)`: the
/// kernel loads the three programs.
const _: () = {
    static SK_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 8, 1, 0);

    const DEST_PORT: u16 = 4443;

    #[inline(always)]
    fn assign_sk(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        sk_map: &'static BpfMap,
    ) -> i32 {
        let skb = skb.cast::<u8>();
        let zero: i32 = 0;
        let sk = bpf_map_lookup_elem(sk_map, ptr::from_ref(&zero).cast());
        if sk.is_null() {
            return 2;
        }
        let ret = bpf_sk_assign(skb, sk.cast(), 0).cast_signed();
        bpf_sk_release(sk.cast());
        if ret != 0 { 2 } else { 0 }
    }

    #[inline(always)]
    fn maybe_assign_tcp(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        data_end: *const u8,
        th: *const u8,
        headers: &mut [u8; 20],
        sk_map: &'static BpfMap,
    ) -> bool {
        if th.wrapping_add(20) > data_end {
            return true;
        }
        let bits = load16(th, 12);
        if (bits >> 9) & 1 == 0
            || (bits >> 12) & 1 != 0
            || load16(th, 2) != u64::from(DEST_PORT.to_be())
        {
            return false;
        }
        for i in 0..20_isize {
            store8(headers.as_mut_ptr(), i, load8(th, i));
        }
        assign_sk(skb, sk_map) != 0
    }

    #[inline(always)]
    fn maybe_assign_udp(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        data_end: *const u8,
        uh: *const u8,
        headers: &mut [u8; 20],
        sk_map: &'static BpfMap,
    ) -> bool {
        if uh.wrapping_add(8) > data_end {
            return true;
        }
        if load16(uh, 2) != u64::from(DEST_PORT.to_be()) {
            return false;
        }
        for i in 0..8_isize {
            store8(headers.as_mut_ptr(), i, load8(uh, i));
        }
        assign_sk(skb, sk_map) != 0
    }

    #[inline(never)]
    fn reuse_accept(
        context: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT,
        >,
        packet: &[u8],
        sk_cookie_seen: &mut u64,
        reuseport_executed: &mut u64,
        headers: &[u8; 20],
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            40,
        ));
        *reuseport_executed = reuseport_executed.wrapping_add(1);
        let range = packet.as_ptr_range();
        let size: usize = match load32(ptr::from_ref(context).cast::<u8>(), 24)
        {
            6 => 20,
            17 => 8,
            _ => return 0,
        };
        if range.start.wrapping_add(size) > range.end {
            return 0;
        }
        for i in 0..size {
            if load8(headers.as_ptr().wrapping_add(i), 0)
                != load8(range.start.wrapping_add(i), 0)
            {
                return 0;
            }
        }
        *sk_cookie_seen = bpf_get_socket_cookie(sk.cast());
        1
    }

    #[inline(never)]
    fn reuse_drop(
        _context: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT,
        >,
        sk_cookie_seen: &mut u64,
        reuseport_executed: &mut u64,
    ) -> u64 {
        *reuseport_executed = reuseport_executed.wrapping_add(1);
        *sk_cookie_seen = 0;
        0
    }

    #[inline(never)]
    fn tc_main(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        headers: &mut [u8; 20],
    ) -> u64 {
        let sk_map = &SK_MAP;
        let context = ptr::from_ref(context);
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let eth = data;
        if eth.wrapping_add(14) > data_end {
            return 2;
        }
        let assigned = if load16(eth, 12) == u64::from(0x0800_u16.to_be()) {
            let iph = data.wrapping_add(14);
            if iph.wrapping_add(20) > data_end {
                return 2;
            }
            match load8(iph, 9) {
                6 => maybe_assign_tcp(
                    context,
                    data_end,
                    iph.wrapping_add(20),
                    headers,
                    sk_map,
                ),
                17 => maybe_assign_udp(
                    context,
                    data_end,
                    iph.wrapping_add(20),
                    headers,
                    sk_map,
                ),
                _ => return 2,
            }
        } else {
            let ip6h = data.wrapping_add(14);
            if ip6h.wrapping_add(40) > data_end {
                return 2;
            }
            match load8(ip6h, 6) {
                6 => maybe_assign_tcp(
                    context,
                    data_end,
                    ip6h.wrapping_add(40),
                    headers,
                    sk_map,
                ),
                17 => maybe_assign_udp(
                    context,
                    data_end,
                    ip6h.wrapping_add(40),
                    headers,
                    sk_map,
                ),
                _ => return 2,
            }
        };
        u64::from(assigned)
    }

    holds!(reuse_drop => [LinuxSafe, XDP]);
    pending!(reuse_accept, tc_main => [LinuxSafe, XDP]);
};

/// `progs/udp_limit.c:17` and `:43`, `sock` and `sock_release`, over the
/// `BPF_MAP_TYPE_SK_STORAGE` map `sk_map` of `int` and the `.bss` globals
/// `invocations` and `in_use`: the `cgroup/sock_create` program returns 1
/// for a `type` (8 of `struct bpf_sock`) other than `SOCK_DGRAM`, takes the
/// storage of the context socket with `BPF_SK_STORAGE_GET_F_CREATE`
/// (returning 0 for null), stores `0xdeadbeef` into it, adds 1 to
/// `invocations`, returns 0 where `in_use` passes 0, and adds 1 to `in_use`
/// and returns 1; the `cgroup/sock_release` program returns 1 for a type
/// other than `SOCK_DGRAM`, 0 where the storage answers null or holds
/// another value than `0xdeadbeef`, and adds 1 to `invocations` and -1 to
/// `in_use`, returning 1. Both exits lie in `[0, 1]`.
/// `prog_tests/udp_limit.c` states `ASSERT_OK_PTR(skel, "skel-load")` on
/// `udp_limit__open_and_load()`: the kernel loads both programs.
const _: () = {
    static SK_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 4, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn sock(
        context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET_SOCK_CREATE,
        >,
        invocations: &AtomicI32,
        in_use: &AtomicI32,
    ) -> u64 {
        let sk_map = &raw const SK_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        if load32(ctx, 8) != 2 {
            return bounded(1, 0, 1);
        }
        let sk_storage =
            bpf_sk_storage_get(sk_map, ctx.cast(), ptr::null_mut(), 1);
        if sk_storage.is_null() {
            return bounded(0, 0, 1);
        }
        store32(sk_storage, 0, 0xdeadbeef);
        invocations.fetch_add(1, Relaxed);
        if in_use.load(Relaxed) > 0 {
            return bounded(0, 0, 1);
        }
        in_use.fetch_add(1, Relaxed);
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn sock_release(
        context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET_SOCK_RELEASE,
        >,
        invocations: &AtomicI32,
        in_use: &AtomicI32,
    ) -> u64 {
        let sk_map = &raw const SK_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        if load32(ctx, 8) != 2 {
            return bounded(1, 0, 1);
        }
        let sk_storage =
            bpf_sk_storage_get(sk_map, ctx.cast(), ptr::null_mut(), 0);
        if sk_storage.is_null() || load32(sk_storage, 0) != 0xdeadbeef {
            return bounded(0, 0, 1);
        }
        invocations.fetch_add(1, Relaxed);
        in_use.fetch_add(-1, Relaxed);
        bounded(1, 0, 1)
    }

    pending!(sock, sock_release => [LinuxSafe, XDP]);
};

/// `*(uN *)(pointer + off)` through a pointer the kernel types by BTF (a
/// socket a helper answers, an argument of a tracing program, an untrusted
/// cast): the probe load of 1, 4 or 8 bytes the kernel translates it to,
/// zero where the address faults, at the offset of the x86-64 kernel BTF.
#[inline(always)]
fn probe8<T>(pointer: *const T, off: isize) -> u8 {
    let mut byte = 0_u8;
    bpf_probe_read_kernel(
        &raw mut byte,
        1,
        pointer.cast::<u8>().wrapping_offset(off),
    );
    byte
}

/// [`probe8`] of 4 bytes.
#[inline(always)]
fn probe32<T>(pointer: *const T, off: isize) -> u32 {
    let mut word = 0_u32;
    bpf_probe_read_kernel(
        (&raw mut word).cast(),
        4,
        pointer.cast::<u8>().wrapping_offset(off),
    );
    word
}

/// [`probe8`] of 8 bytes.
#[inline(always)]
fn probe64<T>(pointer: *const T, off: isize) -> u64 {
    let mut word = 0_u64;
    bpf_probe_read_kernel(
        (&raw mut word).cast(),
        8,
        pointer.cast::<u8>().wrapping_offset(off),
    );
    word
}

/// The pointer a probe load answers.
#[inline(always)]
fn probe_ptr<T, U>(pointer: *const T, off: isize) -> *const U {
    kernel_pointer(probe64(pointer, off))
}

/// `progs/mptcp_sock.c:9` to `:88`: `_sockops`, a `sockops` program that
/// returns 1 past an `op` apart from `BPF_SOCK_OPS_TCP_CONNECT_CB` (3), a
/// null `ctx->sk` and a null `bpf_skc_to_tcp_sock`, reads `is_mptcp` (2356 of
/// `struct tcp_sock`, present by `bpf_core_field_exists`), and takes the
/// socket storage `socket_storage_map` (48-byte `struct mptcp_storage`:
/// `invoked` 0, `is_mptcp` 4, `sk` 8, `token` 16, `first` 24, `ca_name` 32)
/// of the TCP socket, zeroing `token`, `ca_name` and `first`, or of the
/// `struct mptcp_sock` `bpf_skc_to_mptcp_sock` answers, copying its `token`
/// (1568), `ca_name` (1924) and `first` (1728); it adds 1 to `invoked` and
/// stores `is_mptcp` and the socket, returning 1 at every exit; and
/// `trace_mptcp_pm_new_connection` (`fentry/mptcp_pm_new_connection`), which
/// stores `msk->token` into the global `token` for a client side.
/// `prog_tests/mptcp.c` states `ASSERT_OK_PTR(sock_skel, "skel_open_load")`
/// on `mptcp_sock__open_and_load()`: the kernel loads both programs.
const _: () = {
    static SOCKET_STORAGE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 48, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn _sockops(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u64 {
        let socket_storage_map = &raw const SOCKET_STORAGE_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let op = low32(load32(ctx, 0));
        let sk = kernel_pointer::<Socket>(load64(ctx, 184)).cast::<u8>();
        if op.cast_signed() != 3 {
            return 1;
        }
        if sk.is_null() {
            return 1;
        }
        let tsk = bpf_skc_to_tcp_sock(sk.cast());
        if tsk.is_null() {
            return 1;
        }
        let is_mptcp =
            probe8(tsk, field!(TcpSock, is_mptcp).cast_signed()) != 0;
        let storage;
        if !is_mptcp {
            storage = bpf_sk_storage_get(
                socket_storage_map,
                sk.cast(),
                ptr::null_mut(),
                1,
            );
            if storage.is_null() {
                return 1;
            }
            store32(storage, 16, 0);
            store64(storage, 32, 0);
            store64(storage, 40, 0);
            store64(storage, 24, 0);
        } else {
            let msk = bpf_skc_to_mptcp_sock(sk.cast());
            if msk.is_null() {
                return 1;
            }
            storage = bpf_sk_storage_get(
                socket_storage_map,
                msk.cast(),
                ptr::null_mut(),
                1,
            );
            if storage.is_null() {
                return 1;
            }
            store32(
                storage,
                16,
                u64::from(probe32(msk, field!(MptcpSock, token).cast_signed())),
            );
            store64(
                storage,
                32,
                probe64(msk, field!(MptcpSock, ca_name).cast_signed()),
            );
            store64(
                storage,
                40,
                probe64(msk, field!(MptcpSock, ca_name).cast_signed() + 8),
            );
            store64(
                storage,
                24,
                probe64(msk, field!(MptcpSock, first).cast_signed()),
            );
        }
        store32(storage, 0, load32(storage, 0).wrapping_add(1));
        store32(storage, 4, u64::from(is_mptcp));
        store64(storage, 8, address(sk));
        1
    }

    #[inline(never)]
    fn trace_mptcp_pm_new_connection(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        token: &mut u32,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let server_side = low32(load32(context, 16)).cast_signed();
        if server_side == 0 {
            let msk = kernel_pointer::<kernel::MptcpSock>(load64(context, 0));
            *token = probe32(msk, field!(MptcpSock, token).cast_signed());
        }
        0
    }

    pending!(_sockops, trace_mptcp_pm_new_connection => [LinuxSafe, XDP]);
};

/// `progs/mptcp_subflow.c:9` to `:128` with `progs/mptcp_bpf.h`:
/// `mptcp_subflow`, a `sockops` program that for
/// `BPF_SOCK_OPS_TCP_CONNECT_CB` (3) and a non-null socket whose
/// `bpf_skc_to_mptcp_sock` answers counts the subflows of its `token` in
/// `mptcp_sf` (`BPF_MAP_TYPE_HASH` of 4-byte keys and values) through
/// `__sync_fetch_and_add`, or inserts 1, sets `SO_MARK` (36 of `SOL_SOCKET`
/// 1) to the count through `bpf_setsockopt`, and for the mark 2 sets
/// `TCP_CONGESTION` (13 of `SOL_TCP` 6) to the 16-byte global `cc`
/// (`"reno"`), returning 1; and `_getsockopt_subflow`, a `cgroup/getsockopt`
/// program that returns 1 for a pid apart from the global `pid`, a null
/// `ctx->sk`, a `protocol` (12 of `struct bpf_sock`) apart from
/// `IPPROTO_MPTCP` (262) and options apart from `SO_MARK` and
/// `TCP_CONGESTION`, casts the socket to `struct mptcp_sock` through
/// `bpf_core_cast`, sets `ctx->retval` to -1 where `pm.extra_subflows` (1854)
/// stands apart from 1, and walks `conn_list` (1672, the `node` 0 of each
/// `struct mptcp_subflow_context`) under `can_loop`, checking the
/// `sk_mark` (540) of each `tcp_sock` (224) against the order of the
/// subflow, or the name (88 of `struct tcp_congestion_ops`) of the
/// `icsk_ca_ops` (1248) of the mark 2 against `cc` through
/// `__builtin_memcmp`, setting `ctx->retval` to -2 at a mismatch; it returns
/// 1. The type id of `struct mptcp_sock` reads as an argument.
/// `prog_tests/mptcp.c` states `ASSERT_OK_PTR(skel, "skel_open_load:
/// mptcp_subflow")`: the kernel loads both programs.
const _: () = {
    static MPTCP_SF: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 100, 0);

    #[inline(never)]
    fn mptcp_subflow(
        skops: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        cc: &[u8; 16],
    ) -> u64 {
        let mptcp_sf = &raw const MPTCP_SF;
        let skops = ptr::from_ref(skops).cast::<u8>();
        let op = low32(load32(skops, 0));
        let init: u32 = 1;
        if op != 3 {
            return 1;
        }
        let sk = kernel_pointer::<Socket>(load64(skops, 184));
        if sk.is_null() {
            return 1;
        }
        let msk = bpf_skc_to_mptcp_sock(sk.cast());
        if msk.is_null() {
            return 1;
        }
        let key = probe32(msk, field!(MptcpSock, token).cast_signed());
        let cnt = bpf_map_lookup_elem(mptcp_sf, (&raw const key).cast());
        let mark: u32;
        if cnt.is_null() {
            bpf_map_update_elem(
                mptcp_sf,
                (&raw const key).cast(),
                (&raw const init).cast(),
                0,
            );
            mark = init;
        } else {
            // SAFETY: `cnt` names the 4-byte value of `mptcp_sf` the lookup
            // answers, past its null check.
            let counter = unsafe { AtomicI32::from_ptr(cnt.cast()) };
            counter.fetch_add(1, SeqCst);
            mark = low32(load32(cnt, 0));
        }
        let err = bpf_setsockopt(skops, 1, 36, (&raw const mark).cast(), 4)
            .cast_signed();
        if err < 0 {
            return 1;
        }
        if mark == 2 {
            bpf_setsockopt(skops, 6, 13, cc.as_ptr(), 16);
        }
        1
    }

    #[inline(never)]
    fn _getsockopt_subflow(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
        pid_tgid: u64,
        pid: &i32,
        cc: &[u8; 16],
        mptcp_sock_id: u32,
        mut count: u64,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        let sk = kernel_pointer::<Socket>(load64(ctx, 0)).cast::<u8>();
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 1;
        }
        if sk.is_null() || load32(sk, 12) != 262 {
            return 1;
        }
        let level = low32(load32(ctx, 24)).cast_signed();
        let optname = low32(load32(ctx, 28)).cast_signed();
        if !(level == 1 && optname == 36) && !(level == 6 && optname == 13) {
            return 1;
        }
        let msk = bpf_rdonly_cast(sk, u64::from(mptcp_sock_id));
        if probe8(msk, field!(MptcpSock, pm.extra_subflows).cast_signed()) != 1
        {
            store32(ctx, 36, u64::from((-1_i32).cast_unsigned()));
            return 1;
        }
        let head = field_of(msk, field!(MptcpSock, conn_list));
        let mut subflow: *const u8 =
            probe_ptr(msk, field!(MptcpSock, conn_list).cast_signed());
        if optname == 36 {
            let mut i: u32 = 0;
            while subflow != head && !may_goto(&mut count) {
                let ssk: *const u8 = probe_ptr(
                    subflow,
                    field!(MptcpSubflowContext, tcp_sock).cast_signed(),
                );
                i = i.wrapping_add(1);
                if probe32(ssk, field!(Sock, sk_mark).cast_signed()) != i {
                    store32(ctx, 36, u64::from((-2_i32).cast_unsigned()));
                    break;
                }
                subflow = probe_ptr(
                    subflow,
                    field!(MptcpSubflowContext, node).cast_signed(),
                );
            }
            return 1;
        }
        while subflow != head && !may_goto(&mut count) {
            let ssk: *const u8 = probe_ptr(
                subflow,
                field!(MptcpSubflowContext, tcp_sock).cast_signed(),
            );
            let ops: *const u8 = probe_ptr(
                ssk,
                field!(InetConnectionSock, icsk_ca_ops).cast_signed(),
            );
            let mut differs = false;
            let mut i: usize = 0;
            while i < 16 {
                if probe8(
                    ops,
                    (field!(TcpCongestionOps, name) + i).cast_signed(),
                ) != cc[i]
                {
                    differs = true;
                }
                i += 1;
            }
            if probe32(ssk, field!(Sock, sk_mark).cast_signed()) == 2 && differs
            {
                store32(ctx, 36, u64::from((-2_i32).cast_unsigned()));
                break;
            }
            subflow = probe_ptr(
                subflow,
                field!(MptcpSubflowContext, node).cast_signed(),
            );
        }
        1
    }

    pending!(mptcp_subflow, _getsockopt_subflow => [LinuxSafe, XDP]);
};

/// `progs/mptcpify.c:9` to `:24`, `mptcpify`: an
/// `fmod_ret/update_socket_protocol` program that returns `protocol` for a
/// pid apart from the global `pid`, and `IPPROTO_MPTCP` (262) for an
/// `AF_INET` (2) or `AF_INET6` (10) family, a `type & SOCK_TYPE_MASK` (0xf)
/// of `SOCK_STREAM` (1) and a `protocol` of 0 or `IPPROTO_TCP` (6).
/// `prog_tests/mptcp.c` states `ASSERT_OK_PTR(mptcpify_skel,
/// "skel_open_load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn mptcpify(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_MODIFY_RETURN,
        >,
        pid_tgid: u64,
        pid: &i32,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let family = low32(load32(ctx, 0)).cast_signed();
        let r#type = low32(load32(ctx, 8)).cast_signed();
        let protocol = low32(load32(ctx, 16)).cast_signed();
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return i64::from(protocol).cast_unsigned();
        }
        if (family == 2 || family == 10)
            && r#type & 0xf == 1
            && (protocol == 0 || protocol == 6)
        {
            return 262;
        }
        i64::from(protocol).cast_unsigned()
    }

    holds!(mptcpify => [LinuxSafe, XDP]);
};

/// `progs/test_skc_to_unix_sock.c:8` to `:40`, `unix_listen`: an
/// `fentry/unix_listen` program that returns 0 for a pid apart from the
/// `const volatile` `my_pid`, for a null `bpf_skc_to_unix_sock(sock->sk)`
/// (`sk` 24 of `struct socket`) and for a `sun_path[0]` (10, past `name` 8
/// of `struct unix_address`) apart from 0, and copies `'@'` and the bytes 1
/// to `addr->len - sizeof(short)` (`len` 4) of `sun_path`, below
/// `sizeof(struct sockaddr_un)` (110), into the 256-byte global `path`
/// (`addr` 784 of `struct unix_sock`). `prog_tests/skc_to_unix_sock.c`
/// states `ASSERT_OK(err, "could not load BPF object")` on
/// `test_skc_to_unix_sock__load`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn unix_listen(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid_tgid: u64,
        my_pid: &i32,
        path: &mut [u8; 256],
    ) -> u64 {
        let sock = kernel_pointer::<kernel::Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let pid = low32(pid_tgid >> 32).cast_signed();
        if pid != *my_pid {
            return 0;
        }
        let unix_sk = bpf_skc_to_unix_sock(probe_ptr(
            sock,
            field!(Socket, sk).cast_signed(),
        ));
        if unix_sk.is_null() {
            return 0;
        }
        let addr: *const kernel::UnixAddress =
            probe_ptr(unix_sk, field!(UnixSock, addr).cast_signed());
        if probe8(
            addr,
            (field!(UnixAddress, name) + field!(SockaddrUn, sun_path))
                .cast_signed(),
        ) != 0
        {
            return 0;
        }
        let len = probe32(addr, field!(UnixAddress, len).cast_signed())
            .cast_signed()
            .wrapping_sub(2);
        path[0] = b'@';
        let mut i: i32 = 1;
        while i < len {
            if i >= 110 {
                break;
            }
            path[offset(u64::from(i.cast_unsigned()))] = probe8(
                addr,
                (field!(UnixAddress, name) + field!(SockaddrUn, sun_path))
                    .cast_signed()
                    + isize::try_from(i).unwrap_or(0),
            );
            i += 1;
        }
        0
    }

    pending!(unix_listen => [LinuxSafe, XDP]);
};

/// `progs/sk_bypass_prot_mem.c:10` to `:106` with `progs/err.h`:
/// `fentry_tcp_init_sock` and `fentry_udp_init_sock`, which where the global
/// `tcp_activated` or `udp_activated` holds read
/// `sk->__sk_common.skc_prot->memory_allocated->counter` (`skc_prot` 40,
/// `memory_allocated` 256 of `struct proto`) through `bpf_core_cast`, add the
/// per-CPU `tcp_memory_per_cpu_fw_alloc` or `udp_memory_per_cpu_fw_alloc`
/// ksym of each of `nr_cpus` CPUs through `bpf_loop` and `bpf_per_cpu_ptr`,
/// store the sum into `tcp_memory_allocated` or `udp_memory_allocated` and
/// clear the flag; and `sock_create` (`cgroup/sock_create`), which sets and
/// reads back `SK_BPF_BYPASS_PROT_MEM` (1010 of `SOL_SOCKET` 1) and returns 1
/// where it reads 1, and otherwise sets the return value to the error
/// (`-EINVAL` -22 for another value) through `set_if_not_errno_or_zero` and
/// `bpf_set_retval`, returning 0. The two `fentry` programs take the 1
/// argument of `tcp_init_sock(struct sock *sk)` and `udp_init_sock(struct
/// sock *sk)` as their context. The type id of `struct sock` and the ksym
/// addresses read as arguments. `prog_tests/sk_bypass_prot_mem.c`
/// states `ASSERT_OK_PTR(skel, "open_and_load")`: the kernel loads the three
/// programs.
const _: () = {
    #[inline(never)]
    extern "C" fn drain_memory_per_cpu_fw_alloc(
        i: u64,
        sk_prot_ctx: *mut u8,
    ) -> i64 {
        let memory_allocated: *mut u8 =
            ptr::with_exposed_provenance_mut(offset(load64(sk_prot_ctx, 0)));
        let per_cpu: *const u8 =
            ptr::with_exposed_provenance(offset(load64(sk_prot_ctx, 8)));
        let memory_per_cpu_fw_alloc =
            bpf_per_cpu_ptr(per_cpu, u64::from(low32(i)));
        if !memory_per_cpu_fw_alloc.is_null() {
            let add = i64::from(
                low32(load32(memory_per_cpu_fw_alloc, 0)).cast_signed(),
            );
            store64(
                memory_allocated,
                0,
                load64(memory_allocated, 0).wrapping_add(add.cast_unsigned()),
            );
        }
        0
    }

    #[inline(always)]
    fn get_memory_allocated(
        sk: *const kernel::Sock,
        memory_per_cpu_fw_alloc: *const u8,
        nr_cpus: i32,
        sock_id: u32,
    ) -> i64 {
        let sk = bpf_rdonly_cast(sk.cast(), u64::from(sock_id));
        let prot: *const kernel::Proto =
            probe_ptr(sk, field!(Sock, __sk_common.skc_prot).cast_signed());
        let atomic: *const u8 =
            probe_ptr(prot, field!(Proto, memory_allocated).cast_signed());
        let mut memory_allocated = probe64(atomic, 0).cast_signed();
        let mut sk_prot_ctx = [0_u64; 2];
        sk_prot_ctx[0] = address(&raw mut memory_allocated);
        sk_prot_ctx[1] = address(memory_per_cpu_fw_alloc);
        bpf_loop(
            u64::from(nr_cpus.cast_unsigned()),
            drain_memory_per_cpu_fw_alloc,
            sk_prot_ctx.as_mut_ptr().cast(),
            0,
        );
        memory_allocated
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro init_sock($($name:ident,)+) {
        $(
            #[inline(never)]
            fn $name(
                context: &BpfRawTracepointArgs<
                    1,
                    BPF_PROG_TYPE_TRACING,
                    BPF_TRACE_FENTRY,
                >,
                activated: &mut bool,
                memory_allocated: &mut i64,
                memory_per_cpu_fw_alloc: *const u8,
                nr_cpus: &i32,
                sock_id: u32,
            ) -> u64 {
                let sk = kernel_pointer::<kernel::Sock>(load64(
                    ptr::from_ref(context).cast::<u8>(),
                    0,
                ));
                if !*activated {
                    return 0;
                }
                *memory_allocated = get_memory_allocated(
                    sk,
                    memory_per_cpu_fw_alloc,
                    *nr_cpus,
                    sock_id,
                );
                *activated = false;
                0
            }
        )+

        pending!($($name,)+ => [LinuxSafe, XDP]);
    }

    init_sock!(fentry_tcp_init_sock, fentry_udp_init_sock,);

    #[inline(never)]
    fn sock_create(
        ctx: &BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_CREATE>,
    ) -> u64 {
        let ctx = ptr::from_ref(ctx).cast::<u8>();
        let mut val: i32 = 1;
        let mut err = low32(
            bpf_setsockopt(ctx, 1, 1010, (&raw const val).cast(), 4)
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        'err: {
            if err != 0 {
                break 'err;
            }
            val = 0;
            err = low32(
                bpf_getsockopt(ctx, 1, 1010, (&raw mut val).cast(), 4)
                    .cast_signed()
                    .cast_unsigned(),
            )
            .cast_signed();
            if err != 0 {
                break 'err;
            }
            if val != 1 {
                err = -22;
                break 'err;
            }
            return 1;
        }
        if !(-4095..=0).contains(&err) {
            err = -14;
        }
        bpf_set_retval(i64::from(err).cast_unsigned());
        0
    }

    pending!(sock_create => [LinuxSafe, XDP]);
};

/// `progs/cgroup_tcp_skb.c:12` to `:382` with `cgroup_tcp_skb.h`: eight
/// `cgroup_skb` programs that follow the TCP state machine of a socket of
/// the global `g_sock_port` through the states of `cgroup_tcp_skb.h`
/// (`INIT` 0, `CLOSED` 1, `SYN_SENT` 2, `SYN_RECV_SENDING_SYN_ACK` 3,
/// `SYN_RECV` 4, `ESTABLISHED` 5, `FIN_WAIT1` 6, `FIN_WAIT2` 7,
/// `CLOSE_WAIT_SENDING_ACK` 8, `CLOSE_WAIT` 9, `LAST_ACK` 11,
/// `TIME_WAIT_SENDING_ACK` 12, `TIME_WAIT` 13): each takes the TCP header
/// through the global function `needed_tcp_pkt` (an IPv6 packet, a
/// `protocol` of `htons(ETH_P_IPV6)` 0xdd86, the 40-byte header through
/// `bpf_skb_load_bytes` with `nexthdr` (6) `IPPROTO_TCP` (6), the 20-byte TCP
/// header past it with `source` (0) or `dest` (2) `htons(g_sock_port)`),
/// returns 1 at 0, adds 1 to `g_packet_count`, and steps the state through
/// the static functions of its side (`egress_accept`, `ingress_accept`,
/// `egress_connect`, `ingress_connect`, `egress_close_remote`,
/// `ingress_close_remote`, `egress_close_local`, `ingress_close_local`, the
/// flags `fin`, `syn` and `ack` the bits 0, 1 and 4 of the byte 13), adding
/// 1 to `g_unexpected` for a segment no state admits; each returns 1. The
/// globals, which the global function reaches, read as `static mut` items
/// of the block, and `skb->protocol` as an argument of the global function.
/// `prog_tests/cgroup_tcp_skb.c` states `ASSERT_OK(!skel, "skel_open_load")`
/// on `cgroup_tcp_skb__open_and_load()`: the kernel loads the eight programs.
const _: () = {
    static mut G_SOCK_PORT: u16 = 0;
    static mut G_SOCK_STATE: u32 = 0;
    static mut G_UNEXPECTED: i32 = 0;
    static mut G_PACKET_COUNT: u32 = 0;

    #[inline(always)]
    fn state() -> u32 {
        low32(load32((&raw const G_SOCK_STATE).cast(), 0))
    }

    #[inline(always)]
    fn set_state(value: u32) {
        store32((&raw mut G_SOCK_STATE).cast(), 0, u64::from(value));
    }

    #[inline(always)]
    fn unexpected() {
        let p = (&raw mut G_UNEXPECTED).cast::<u8>();
        store32(p, 0, load32(p, 0).wrapping_add(1));
    }

    #[inline(always)]
    fn fin(tcph: &[u8; 20]) -> bool {
        tcph[13] & 1 != 0
    }

    #[inline(always)]
    fn syn(tcph: &[u8; 20]) -> bool {
        tcph[13] & 2 != 0
    }

    #[inline(always)]
    fn ack(tcph: &[u8; 20]) -> bool {
        tcph[13] & 0x10 != 0
    }

    #[inline(never)]
    fn needed_tcp_pkt<const EXPECTED_ATTACH_TYPE: u32>(
        skb: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, EXPECTED_ATTACH_TYPE>,
        tcph: &mut [u8; 20],
    ) -> i32 {
        global();
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut ip6h = [0_u8; 40];
        if load32(skb, 16) != 0xdd86 {
            return 0;
        }
        if bpf_skb_load_bytes(skb, 0, ip6h.as_mut_ptr(), 40).cast_signed() != 0
        {
            return 0;
        }
        if ip6h[6] != 6 {
            return 0;
        }
        if bpf_skb_load_bytes(skb, 40, tcph.as_mut_ptr(), 20).cast_signed() != 0
        {
            return 0;
        }
        let port = u64::from(
            low16(load16((&raw const G_SOCK_PORT).cast(), 0)).swap_bytes(),
        );
        if load16(tcph.as_ptr(), 0) != port && load16(tcph.as_ptr(), 2) != port
        {
            return 0;
        }
        1
    }

    #[inline(always)]
    fn egress_accept(tcph: &[u8; 20]) -> bool {
        if state() == 3 {
            if fin(tcph) || !syn(tcph) || !ack(tcph) {
                unexpected();
            } else {
                set_state(4);
            }
            return true;
        }
        false
    }

    #[inline(always)]
    fn ingress_accept(tcph: &[u8; 20]) -> bool {
        match state() {
            0 => {
                if !syn(tcph) || fin(tcph) || ack(tcph) {
                    unexpected();
                } else {
                    set_state(3);
                }
            }
            4 => {
                if fin(tcph) || syn(tcph) || !ack(tcph) {
                    unexpected();
                } else {
                    set_state(5);
                }
            }
            _ => return false,
        }
        true
    }

    #[inline(always)]
    fn egress_connect(tcph: &[u8; 20]) -> bool {
        if state() == 0 {
            if !syn(tcph) || fin(tcph) || ack(tcph) {
                unexpected();
            } else {
                set_state(2);
            }
            return true;
        }
        false
    }

    #[inline(always)]
    fn ingress_connect(tcph: &[u8; 20]) -> bool {
        if state() == 2 {
            if fin(tcph) || !syn(tcph) || !ack(tcph) {
                unexpected();
            } else {
                set_state(5);
            }
            return true;
        }
        false
    }

    #[inline(always)]
    fn egress_close_remote(tcph: &[u8; 20]) -> bool {
        match state() {
            5 => {}
            8 => {
                if fin(tcph) || syn(tcph) || !ack(tcph) {
                    unexpected();
                } else {
                    set_state(9);
                }
            }
            9 => {
                if fin(tcph) {
                    set_state(11);
                } else {
                    unexpected();
                }
            }
            _ => return false,
        }
        true
    }

    #[inline(always)]
    fn ingress_close_remote(tcph: &[u8; 20]) -> bool {
        match state() {
            5 => {
                if fin(tcph) {
                    set_state(8);
                }
            }
            11 => {
                if fin(tcph) || syn(tcph) || !ack(tcph) {
                    unexpected();
                } else {
                    set_state(1);
                }
            }
            _ => return false,
        }
        true
    }

    #[inline(always)]
    fn egress_close_local(tcph: &[u8; 20]) -> bool {
        match state() {
            5 => {
                if fin(tcph) {
                    set_state(6);
                }
            }
            12 => {
                if fin(tcph) || syn(tcph) || !ack(tcph) {
                    unexpected();
                } else {
                    set_state(13);
                }
            }
            _ => return false,
        }
        true
    }

    #[inline(always)]
    fn ingress_close_local(tcph: &[u8; 20]) -> bool {
        match state() {
            5 => {}
            6 => {
                if fin(tcph) || syn(tcph) || !ack(tcph) {
                    unexpected();
                } else {
                    set_state(7);
                }
            }
            7 => {
                if !fin(tcph) || syn(tcph) || !ack(tcph) {
                    unexpected();
                } else {
                    set_state(12);
                }
            }
            _ => return false,
        }
        true
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro side($($name:ident: $attach:ident, $first:ident, $second:ident;)+) {
        $(
            #[inline(never)]
            fn $name(context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, $attach>) -> u64 {
                let mut tcph = [0_u8; 20];
                if needed_tcp_pkt(context, &mut tcph) == 0 {
                    return 1;
                }
                let count = (&raw mut G_PACKET_COUNT).cast::<u8>();
                store32(count, 0, load32(count, 0).wrapping_add(1));
                if $first(&tcph) || $second(&tcph) {
                    return 1;
                }
                unexpected();
                1
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    side!(
        server_egress: BPF_CGROUP_INET_EGRESS, egress_accept, egress_close_remote;
        server_ingress: BPF_CGROUP_INET_INGRESS, ingress_accept, ingress_close_remote;
        server_egress_srv: BPF_CGROUP_INET_EGRESS, egress_accept, egress_close_local;
        server_ingress_srv: BPF_CGROUP_INET_INGRESS, ingress_accept, ingress_close_local;
        client_egress_srv: BPF_CGROUP_INET_EGRESS, egress_connect, egress_close_remote;
        client_ingress_srv: BPF_CGROUP_INET_INGRESS, ingress_connect, ingress_close_remote;
        client_egress: BPF_CGROUP_INET_EGRESS, egress_connect, egress_close_local;
        client_ingress: BPF_CGROUP_INET_INGRESS, ingress_connect, ingress_close_local;
    );
};

/// `tools/testing/selftests/net/reuseport_bpf.c:93` to `:130` and `:337` to
/// `:345`, and `tools/testing/selftests/net/reuseport_bpf_numa.c:73` to
/// `:105`: `attach_ebpf(fd, mod)` loads the `socket` program `r6 = r1; r0 =
/// *(u32 *)skb[0]; r0 %= mod; exit` (`BPF_ALU64 | BPF_MOD | BPF_K`) with
/// `mod` 5, 10 and 20 (`p.recv_socks / 2` and `p.recv_socks` of the
/// parameter sets, and the fixed 10); `test_filter_no_reuseport` loads `r0 =
/// 10; exit`; and the `attach_bpf` of `reuseport_bpf_numa.c` loads `call
/// bpf_get_numa_node_id; exit` with the license `""`. Each file states
/// `error(1, errno, "ebpf error...")` where `BPF_PROG_LOAD` answers below 0:
/// the kernel loads the five programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro attach_ebpf($($name:ident: $mod:literal;)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
                packet: &[u8],
            ) -> u64 {
                let Some(r0) = legacy_load::<4>(packet, 0) else {
                    return 0;
                };
                mod64(r0, $mod)
            }
        )+
    }

    attach_ebpf! {
        reuseport_bpf_attach_ebpf_5: 5;
        reuseport_bpf_attach_ebpf_10: 10;
        reuseport_bpf_attach_ebpf_20: 20;
    }

    #[inline(never)]
    fn reuseport_bpf_test_filter_no_reuseport_ecode(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 10;
        r0
    }

    #[inline(never)]
    fn reuseport_bpf_numa_attach_bpf(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        bpf_get_numa_node_id()
    }

    holds!(
        reuseport_bpf_test_filter_no_reuseport_ecode,
        reuseport_bpf_numa_attach_bpf,
        => [LinuxSafe, XDP]
    );
    pending!(
        reuseport_bpf_attach_ebpf_5,
        reuseport_bpf_attach_ebpf_10,
        reuseport_bpf_attach_ebpf_20,
        => [LinuxSafe, XDP]
    );
};

/// `tools/testing/selftests/net/psock_fanout.c:172` to `:216`,
/// `sock_fanout_set_ebpf`: the `socket` program `r6 = r1; r0 = *(u32 *)(r6 +
/// len_off)` (`len`, 0 of `struct __sk_buff`), which exits with the length
/// below `DATA_LEN` (100) through `goto +4`, and otherwise loads `r0 = *(u8
/// *)skb[0x50]` and exits on `DATA_CHAR` (`'a'`) or `DATA_CHAR_1` (`'b'`)
/// and with `w0 = 0` past both. `psock_fanout.c` states `perror("bpf")` and
/// `exit(1)` where `BPF_PROG_LOAD` answers below 0: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn psock_fanout_sock_fanout_set_ebpf(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        packet: &[u8],
    ) -> u64 {
        let mut r0 = load32(ptr::from_ref(context).cast::<u8>(), 0);
        'insn8: {
            if r0 < 100 {
                break 'insn8;
            }
            let Some(value) = legacy_load::<1>(packet, 0x50) else {
                return 0;
            };
            r0 = value;
            if r0 == u64::from(b'a') {
                break 'insn8;
            }
            if r0 == u64::from(b'b') {
                break 'insn8;
            }
            r0 = u64::from(0_u32);
        }
        r0
    }

    pending!(psock_fanout_sock_fanout_set_ebpf => [LinuxSafe, XDP]);
};
