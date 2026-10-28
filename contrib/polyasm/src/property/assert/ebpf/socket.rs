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

use core::ptr;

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
const _: () = {
    #[inline(never)]
    fn skb_sk_no_null_check(sk: *const u8) -> u64 {
        let r1 = sk;
        let _r0 = load32(r1, 0);
        0
    }

    #[inline(never)]
    fn sk_family_non_fullsock_field_1(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let _r0 = load32(r1, 4);
        0
    }

    #[inline(never)]
    fn sk_rx_queue_mapping_no_sign_ext(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0xdead;
        }
        let r0 = load32(r1, 76);
        r0 >> 32
    }

    #[inline(never)]
    fn sk_rx_queue_mapping_narrow_load_mask(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0xdead;
        }
        let r0 = load16(r1, 76);
        r0 >> 16
    }

    holds!(
        sk_family_non_fullsock_field_1,
        sk_rx_queue_mapping_no_sign_ext,
        sk_rx_queue_mapping_narrow_load_mask,
        => [LinuxSafe, XDP]
    );
    breaks!(skb_sk_no_null_check => [LinuxSafe, XDP]);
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
const _: () = {
    #[inline(never)]
    fn sk_sk_type_fullsock_field_1(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn sk_no_skb_sk_check_1(sk: *const u8) -> u64 {
        let r1 = sk;
        let _r0 = bpf_sk_fullsock(r1);
        0
    }

    #[inline(never)]
    fn no_null_check_on_ret_1(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        let _r0 = load32(r0, 8);
        0
    }

    breaks!(
        sk_sk_type_fullsock_field_1,
        sk_no_skb_sk_check_1,
        no_null_check_on_ret_1,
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
const _: () = {
    #[inline(never)]
    fn sk_sk_type_fullsock_field_2(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0, 8);
        0
    }

    #[inline(never)]
    fn sk_family_non_fullsock_field_2(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0, 4);
        0
    }

    #[inline(never)]
    fn sk_sk_state_narrow_load(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = load8(r0, 72);
        0
    }

    #[inline(never)]
    fn port_word_load_backward_compatibility(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0, 48);
        0
    }

    #[inline(never)]
    fn sk_dst_port_half_load(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = load16(r0, 48);
        0
    }

    #[inline(never)]
    fn dst_port_half_load_invalid_1(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn sk_dst_port_byte_load(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r2 = load8(r0, 48);
        let _r2 = load8(r0, 48 + 1);
        0
    }

    #[inline(never)]
    fn dst_port_byte_load_invalid(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn dst_port_half_load_invalid_2(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn dst_ip6_load_2nd_byte(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = load8(r0, 56 + 1);
        0
    }

    #[inline(never)]
    fn sk_sk_type_narrow_load(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = load8(r0, 8);
        0
    }

    #[inline(never)]
    fn sk_sk_protocol_narrow_load(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = load8(r0, 12);
        0
    }

    #[inline(never)]
    fn skb_sk_beyond_last_field_1(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    holds!(
        sk_sk_type_fullsock_field_2,
        sk_family_non_fullsock_field_2,
        sk_sk_state_narrow_load,
        port_word_load_backward_compatibility,
        sk_dst_port_half_load,
        sk_dst_port_byte_load,
        dst_ip6_load_2nd_byte,
        sk_sk_type_narrow_load,
        sk_sk_protocol_narrow_load,
        => [LinuxSafe, XDP]
    );
    breaks!(
        dst_port_half_load_invalid_1,
        dst_port_byte_load_invalid,
        dst_port_half_load_invalid_2,
        skb_sk_beyond_last_field_1,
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
const _: () = {
    #[inline(never)]
    fn sk_no_skb_sk_check_2(sk: *const u8) -> u64 {
        let r1 = sk;
        let _r0 = bpf_tcp_sock(r1);
        0
    }

    #[inline(never)]
    fn no_null_check_on_ret_2(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1);
        let _r0 = load32(r0, 0);
        0
    }

    #[inline(never)]
    fn skb_sk_tp_snd_cwnd_1(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0, 0);
        0
    }

    #[inline(never)]
    fn skb_sk_tp_bytes_acked(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = load64(r0, 88);
        0
    }

    #[inline(never)]
    fn skb_sk_beyond_last_field_2(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn skb_sk_tp_snd_cwnd_2(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        let r0 = bpf_tcp_sock(r1);
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0, 0);
        0
    }

    holds!(
        skb_sk_tp_snd_cwnd_1,
        skb_sk_tp_bytes_acked,
        skb_sk_tp_snd_cwnd_2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        sk_no_skb_sk_check_2,
        no_null_check_on_ret_2,
        skb_sk_beyond_last_field_2,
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
    fn bpf_sk_release_skb_sk(sk: *const u8) -> u64 {
        let r1 = sk;
        if !r1.is_null() {
            bpf_sk_release(r1);
        }
        0
    }

    #[inline(never)]
    fn bpf_sk_fullsock_skb_sk(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        bpf_sk_release(r1);
        1
    }

    #[inline(never)]
    fn bpf_tcp_sock_skb_sk(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_tcp_sock(r1);
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        bpf_sk_release(r1);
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
    #[inline(never)]
    fn sk_null_0_value_null(sk: *const u8, sk_storage_map: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let r4: u64 = 0;
        let r3: u64 = 0;
        let r2 = r0;
        let r1 = sk_storage_map;
        bpf_sk_storage_get(
            r1,
            r2,
            ptr::with_exposed_provenance_mut(offset(r3)),
            r4,
        );
        0
    }

    #[inline(never)]
    fn sk_1_1_value_1(sk: *const u8, sk_storage_map: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let r4: u64 = 1;
        let r3: u64 = 1;
        let r2 = r0;
        let r1 = sk_storage_map;
        bpf_sk_storage_get(
            r1,
            r2,
            ptr::with_exposed_provenance_mut(offset(r3)),
            r4,
        );
        0
    }

    #[inline(never)]
    fn stack_value_1_stack_value(
        sk: *const u8,
        sk_storage_map: *const u8,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2: u64 = 0;
        store64(r10, -8, r2);
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r0 = bpf_sk_fullsock(r1);
        if r0.is_null() {
            return 0;
        }
        let r4: u64 = 1;
        let r3 = r10.wrapping_offset(-8);
        let r2 = r0;
        let r1 = sk_storage_map;
        bpf_sk_storage_get(r1, r2, r3, r4);
        0
    }

    holds!(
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
const _: () = {
    #[inline(never)]
    fn map_lookup_elem_smap_key(sk_storage_map: *const u8) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r1: u64 = 0;
        store32(r10, -4, r1);
        let r2 = r10.wrapping_offset(-4);
        let r1 = sk_storage_map;
        let _r0 = bpf_map_lookup_elem(r1, r2);
        0
    }

    #[inline(never)]
    fn xskmap_key_xs_queue_id(map_xskmap: *const u8) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store32(r10, -8, r1);
        let r2 = r10.wrapping_offset(-8);
        let r1 = map_xskmap;
        let r0 = bpf_map_lookup_elem(r1, r2);
        if r0.is_null() {
            return 0;
        }
        let _r0 = load32(r0, 0);
        0
    }

    #[inline(never)]
    fn map_lookup_elem_sockmap_key(map_sockmap: *const u8) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r1: u64 = 0;
        store32(r10, -4, r1);
        let r2 = r10.wrapping_offset(-4);
        let r1 = map_sockmap;
        let _r0 = bpf_map_lookup_elem(r1, r2);
        0
    }

    #[inline(never)]
    fn map_lookup_elem_sockhash_key(map_sockhash: *const u8) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r1: u64 = 0;
        store32(r10, -4, r1);
        let r2 = r10.wrapping_offset(-4);
        let r1 = map_sockhash;
        let _r0 = bpf_map_lookup_elem(r1, r2);
        0
    }

    #[inline(never)]
    fn field_bpf_sk_release_sk_1(map_sockmap: *const u8) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r1: u64 = 0;
        store32(r10, -4, r1);
        let r2 = r10.wrapping_offset(-4);
        let r1 = map_sockmap;
        let r0 = bpf_map_lookup_elem(r1, r2);
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        let _r0 = load32(r0, 8);
        bpf_sk_release(r1).cast_unsigned()
    }

    #[inline(never)]
    fn field_bpf_sk_release_sk_2(map_sockhash: *const u8) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r1: u64 = 0;
        store32(r10, -4, r1);
        let r2 = r10.wrapping_offset(-4);
        let r1 = map_sockhash;
        let r0 = bpf_map_lookup_elem(r1, r2);
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        let _r0 = load32(r0, 8);
        bpf_sk_release(r1).cast_unsigned()
    }

    holds!(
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
    #[inline(never)]
    fn ctx_reuseport_array_key_flags(
        context: *const u8,
        map_reuseport_array: *const u8,
    ) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r4: u64 = 0;
        let r2: u64 = 0;
        store32(r10, -4, r2);
        let r3 = r10.wrapping_offset(-4);
        let r2 = map_reuseport_array;
        bpf_sk_select_reuseport(context, r2, r3, r4).cast_unsigned()
    }

    #[inline(never)]
    fn reuseport_ctx_sockmap_key_flags(
        context: *const u8,
        map_sockmap: *const u8,
    ) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r4: u64 = 0;
        let r2: u64 = 0;
        store32(r10, -4, r2);
        let r3 = r10.wrapping_offset(-4);
        let r2 = map_sockmap;
        bpf_sk_select_reuseport(context, r2, r3, r4).cast_unsigned()
    }

    #[inline(never)]
    fn reuseport_ctx_sockhash_key_flags(
        context: *const u8,
        map_sockmap: *const u8,
    ) -> u64 {
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r4: u64 = 0;
        let r2: u64 = 0;
        store32(r10, -4, r2);
        let r3 = r10.wrapping_offset(-4);
        let r2 = map_sockmap;
        bpf_sk_select_reuseport(context, r2, r3, r4).cast_unsigned()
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
    fn of_bpf_skc_to_helpers(sk: *const u8) -> u64 {
        let r1 = sk;
        if r1.is_null() {
            return 0;
        }
        let r6 = r1;
        let r0 = bpf_skc_to_tcp_sock(r1);
        let r7 = r0;
        let r1 = r6;
        let r0 = bpf_skc_to_tcp_request_sock(r1);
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
    fn post_bind4_read_src_ip6() -> u64 {
        let _r7 = ended();
        1
    }

    #[inline(never)]
    fn post_bind4_read_mark() -> u64 {
        let _r7 = ended();
        1
    }

    #[inline(never)]
    fn post_bind6_read_src_ip4() -> u64 {
        let _r7 = ended();
        1
    }

    #[inline(never)]
    fn sock_create_read_src_port() -> u64 {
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
    fn skb_pull_data2(sk: *const u8, len: u32) -> i64 {
        bpf_skb_pull_data(sk, len)
    }

    #[inline(never)]
    fn skb_pull_data1(sk: *const u8, len: u32) -> i64 {
        skb_pull_data2(sk, len)
    }

    #[inline(never)]
    fn invalidate_pkt_pointers_from_global_func(
        sk: *const u8,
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
    fn xdp_pull_data2(x: *const u8, len: u32) -> i64 {
        i64::from(bpf_xdp_pull_data(x, len))
    }

    #[inline(never)]
    fn xdp_pull_data1(x: *const u8, len: u32) -> i64 {
        xdp_pull_data2(x, len)
    }

    #[inline(never)]
    fn invalidate_xdp_pkt_pointers_from_global_func(
        x: *const u8,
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
    fn invalidate_xdp_pkt_pointers(x: *const u8, packet: &mut [u8]) -> u64 {
        let p = packet.as_mut_ptr();
        if 4 > packet.len() {
            return 1;
        }
        bpf_xdp_pull_data(x, 0);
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
    #[inline(never)]
    fn tail_call(sk: *const u8, jmp_table: *const u8) -> i64 {
        bpf_tail_call(sk, jmp_table, 0);
        0
    }

    #[inline(never)]
    fn static_tail_call(sk: *const u8, jmp_table: *const u8) -> i64 {
        let ret = 0;
        bpf_tail_call(sk, jmp_table, 0);
        ret
    }

    #[inline(never)]
    fn invalidate_pkt_pointers_by_global_tail_call(
        sk: *const u8,
        packet: &mut [u8],
        jmp_table: *const u8,
    ) -> u64 {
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
        sk: *const u8,
        packet: &mut [u8],
        jmp_table: *const u8,
    ) -> u64 {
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
        sk: *const u8,
        packet: &mut [u8],
        jmp_table: *const u8,
    ) -> u64 {
        let p = packet.as_mut_ptr();
        if 4 > packet.len() {
            return 2;
        }
        bpf_tail_call(sk, jmp_table, 0);
        store32(p, 0, 42);
        0
    }

    holds!(invalidate_pkt_pointers_by_tail_call => [LinuxSafe, XDP]);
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
    #[inline(never)]
    fn test_sched_act() -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn test_sched_cls() -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn test_flow_dissector_delete() -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn test_flow_dissector_update(sockmap: *const u8, zero: &i32) -> u64 {
        let key = ptr::from_ref(zero).cast::<u8>();
        let sk = bpf_map_lookup_elem(sockmap, key);
        if !sk.is_null() {
            let _r0 = ended();
            bpf_sk_release(sk);
        }
        0
    }

    #[inline(never)]
    fn test_trace_iter(
        sk: *const u8,
        sockmap: *const u8,
        sockhash: *const u8,
        zero: &i32,
    ) -> u64 {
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
    fn test_raw_tp_delete() -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn test_raw_tp_update(sockmap: *const u8, zero: &i32) -> u64 {
        let key = ptr::from_ref(zero).cast::<u8>();
        let sk = bpf_map_lookup_elem(sockmap, key);
        if !sk.is_null() {
            let _r0 = ended();
            bpf_sk_release(sk);
        }
        0
    }

    #[inline(never)]
    fn test_sk_lookup(
        sk: *const u8,
        sockmap: *const u8,
        sockhash: *const u8,
        zero: &i32,
    ) -> u64 {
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
        sk: *const u8,
        sockmap: *const u8,
        sockhash: *const u8,
        zero: &i32,
    ) -> u64 {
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
    fn test_socket_filter() -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn test_sockops_delete(
        sockmap: *const u8,
        sockhash: *const u8,
        zero: &i32,
    ) -> u64 {
        let key = ptr::from_ref(zero).cast::<u8>();
        bpf_map_delete_elem(sockmap, key);
        bpf_map_delete_elem(sockhash, key);
        1
    }

    #[inline(never)]
    fn test_sockops_update(sk: *const u8) -> u64 {
        if !sk.is_null() {
            let _r0 = ended();
        }
        1
    }

    #[inline(never)]
    fn test_sockops_update_dedicated(
        context: *const u8,
        sockmap: *const u8,
        sockhash: *const u8,
        zero: &i32,
    ) -> u64 {
        let key = ptr::from_ref(zero).cast::<u8>();
        bpf_sock_map_update(context, sockmap, key, 0);
        bpf_sock_hash_update(context, sockhash, key, 0);
        1
    }

    #[inline(never)]
    fn test_xdp() -> u64 {
        let _r0 = ended();
        2
    }

    holds!(
        test_trace_iter,
        test_sk_lookup,
        test_sk_reuseport,
        test_sockops_delete,
        test_sockops_update_dedicated,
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
