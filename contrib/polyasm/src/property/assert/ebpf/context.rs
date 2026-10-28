//! The context: the fields of `struct __sk_buff`, `struct sk_msg_md`, `struct
//! bpf_sk_lookup`, `struct bpf_sock_addr`, `struct bpf_perf_event_data` and the
//! argument arrays of the tracing programs each program type reads and
//! writes, at the sizes, offsets and alignments the kernel admits per field;
//! the padding and the bytes past each struct; the moved, variable and
//! negative context pointers; the 65535 bytes of a `syscall` context; the
//! context handed to helpers and kfuncs; the packets and kernel objects a
//! context leads to; and the return values of the `cgroup/sock_addr` hooks.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_ctx.c`: `context_stores_via_bpf_atomic`,
//!   `make_ptr_to_ctx_unusable`, `unmodified_ctx_pointer_to_helper`,
//!   `ctx_pointer_to_helper_1` to `ctx_pointer_to_helper_3`,
//!   `or_null_check_1_ctx`, `or_null_check_2_null`, `or_null_check_3_1`,
//!   `null_check_4_ctx_const` to `null_check_8_null_bind`; the nine
//!   `narrow_load` programs, the two `unaligned_access` programs and the five
//!   `padding_access` programs; the thirty-three `syscall_ctx_*` programs; the
//!   twelve `no_rewrite_ctx_access` programs of each of `kprobe`, `tp`,
//!   `raw_tp`, `raw_tp_w`, `fentry`, `cgroup_dev` and `netfilter`.
//! - `progs/verifier_ctx_sk_msg.c`: `access_family_in_sk_msg`,
//!   `remote_ip4_in_sk_msg`, `local_ip4_in_sk_msg`, `remote_port_in_sk_msg`,
//!   `local_port_in_sk_msg`, `remote_ip6_in_sk_msg`, `local_ip6_in_sk_msg`,
//!   `access_size_in_sk_msg`, `of_size_in_sk_msg`, `past_end_of_sk_msg`,
//!   `read_offset_in_sk_msg`, `packet_read_for_sk_msg`,
//!   `packet_write_for_sk_msg`, `direct_packet_access_sk_msg`.
//! - `progs/verifier_ctx_ptr_param.c`: `fentry_ppvoid_as_scalar`,
//!   `fentry_pppvoid_as_scalar`, `fentry_ppfile_as_scalar`,
//!   `fexit_ppfile_as_scalar`.
//! - `progs/verifier_btf_ctx_access.c`: `btf_ctx_access_accept`,
//!   `ctx_access_u32_pointer_accept`, `ctx_access_u32_pointer_reject_32`,
//!   `ctx_access_u32_pointer_reject_16`, `ctx_access_u32_pointer_reject_8`,
//!   `ctx_access_const_void_pointer_accept`.
//! - `progs/verifier_flow_keys.c`: `flow_keys_const_inbounds`,
//!   `flow_keys_const_oob_read`, `flow_keys_const_oob_write`,
//!   `flow_keys_insn_off_oob`, `flow_keys_var_read`.
//! - `progs/verifier_netfilter_ctx.c`: `with_invalid_ctx_access_test1` to
//!   `with_invalid_ctx_access_test5`, `with_valid_ctx_access_test6`,
//!   `skb_len_write`, `skb_data_write`, `with_dynptr_write`,
//!   `with_dynptr_rdwr`, `with_dynptr_store`.
//! - `progs/verifier_sock_addr.c`: the forty-six `*_good_return_code*` and
//!   `*_bad_return_code` programs of `recvmsg4`, `recvmsg6`, `recvmsg_unix`,
//!   `sendmsg4`, `sendmsg6`, `sendmsg_unix`, `getpeername4`, `getpeername6`,
//!   `getpeername_unix`, `getsockname4`, `getsockname6`, `getsockname_unix`,
//!   `bind4`, `bind6`, `connect4`, `connect6` and `connect_unix`.
//! - `progs/verifier_cgroup_skb.c`: `test_1_for_cgroup_skb` to
//!   `test_4_for_cgroup_skb`, `tc_classid_for_cgroup_skb`,
//!   `data_meta_for_cgroup_skb`, `flow_keys_for_cgroup_skb`,
//!   `napi_id_for_cgroup_skb`, `write_tstamp_from_cgroup_skb`,
//!   `read_tstamp_from_cgroup_skb`.
//! - `progs/verifier_lwt.c`: `packet_write_for_lwt_in`,
//!   `packet_write_for_lwt_out`, `packet_write_for_lwt_xmit`,
//!   `packet_read_for_lwt_in`, `packet_read_for_lwt_out`,
//!   `packet_read_for_lwt_xmit`, `checks_for_direct_packet_access`,
//!   `make_headroom_for_lwt_xmit`, `tc_classid_for_lwt_in`,
//!   `tc_classid_for_lwt_out`, `tc_classid_for_lwt_xmit`,
//!   `not_permitted_for_lwt_prog`.
//! - `progs/verifier_raw_tp_writable.c`:
//!   `tracepoint_writable_reject_variable_offset`,
//!   `tracepoint_writable_reject_negative_const_offset`.
//! - `progs/verifier_bitfield_write.c`: `single_field_roundtrip`,
//!   `multiple_field_roundtrip`, `adjacent_field_roundtrip`,
//!   `multibyte_field_roundtrip`.
//! - `progs/verifier_leak_ptr.c`: `leak_pointer_into_ctx_1` to
//!   `leak_pointer_into_ctx_3`, `leak_pointer_into_map_val`.
//! - `progs/lwt_misc.c`: `test_missing_dst`.
//! - `progs/verifier_ldsx.c`: the context programs `ldsx_ctx_1` to
//!   `ldsx_ctx_8`.
//! - `verifier/ctx_skb.c`: all eighty-one programs, "access skb fields ok" to
//!   "pkt_end < pkt taken check".
//! - `verifier/ctx_sk_lookup.c`: "valid 1,2,4,8-byte reads from bpf_sk_lookup",
//!   the nine "invalid 8-byte read from bpf_sk_lookup ... field" programs,
//!   "invalid 4-byte read from bpf_sk_lookup sk field", the 2-byte and 1-byte
//!   forms, "invalid 4-byte read past end of bpf_sk_lookup", the two "invalid
//!   4-byte unaligned read" programs, the four "invalid 8/4/2/1-byte write to
//!   bpf_sk_lookup" programs and "invalid 4-byte write past end of
//!   bpf_sk_lookup".
//! - `verifier/perf_event_sample_period.c`: "check
//!   bpf_perf_event_data->sample_period byte load permitted", "half load
//!   permitted", "word load permitted", "dword load permitted".
//! - `verifier/wide_access.c`: the eight `BPF_SOCK_ADDR_STORE` and the eight
//!   `BPF_SOCK_ADDR_LOAD` programs on `user_ip6[0]` to `[3]` and
//!   `msg_src_ip6[0]` to `[3]`.
//! - `prog_tests/raw_tp_writable_reject_bad_access.c`:
//!   `raw_tp_writable_reject_bad_access/past_end`,
//!   `raw_tp_writable_reject_bad_access/negative_var_off_past_end`.
//! - `prog_tests/raw_tp_writable_test_run.c`: `raw_tp_writable_test_run`
//!   (`trace_program`, `skb_program`).
//! - `prog_tests/ctx_rewrite.c`: the `LDX`, `STX` and `ST` programs of each of
//!   the 20 `test_cases[]`, `SCHED_CLS.tstamp` to `CGROUP_SOCKOPT.optval_end`,
//!   52 programs.
//! - `prog_tests/sock_create.c`: the nine `tests[]`, "AF_INET set priority" to
//!   "load w/o expected_attach_type (compat mode)".
//! - `prog_tests/sock_post_bind.c`: the thirteen `tests[]`, "attach type
//!   mismatch bind4 vs bind6" to "bind6 allow all".
//! - `prog_tests/sockopt.c`: the 41 `tests[]`, "getsockopt: no
//!   expected_attach_type" to "can attach only BPF_CGROUP_GETSOCKOP".
//! - `prog_tests/test_sysctl.c`: the 40 `tests[]`, "sysctl wrong attach_type"
//!   to "bpf_strtol overflow, ERANGE" (37 instruction arrays) and "C prog: deny
//!   all writes", "C prog: deny access by name", "C prog: read tcp_mem", the
//!   three loads of `sysctl_tcp_mem` of `progs/test_sysctl_prog.c`.
//!
//! The offsets stand as the uapi header lays the structs out: `struct
//! __sk_buff` holds 192 bytes (`len` 0, `pkt_type` 4, `mark` 8,
//! `queue_mapping` 12, `protocol` 16, `vlan_present` 20, `vlan_tci` 24,
//! `vlan_proto` 28, `priority` 32, `ingress_ifindex` 36, `ifindex` 40,
//! `tc_index` 44, `cb[0]` to `cb[4]` 48 to 64, `hash` 68, `tc_classid` 72,
//! `data` 76, `data_end` 80, `napi_id` 84, `family` 88, `remote_ip4` 92,
//! `local_ip4` 96, `remote_ip6` 100, `local_ip6` 116, `remote_port` 132,
//! `local_port` 136, `data_meta` 140, `flow_keys` 144, `tstamp` 152,
//! `wire_len` 160, `gso_segs` 164, `sk` 168, `gso_size` 176, `tstamp_type`
//! 180, `hwtstamp` 184); `struct sk_msg_md` 80 bytes (`data` 0, `data_end` 8,
//! `family` 16, `remote_ip4` 20, `local_ip4` 24, `remote_ip6` 28,
//! `local_ip6` 44, `remote_port` 60, `local_port` 64, `size` 68, `sk` 72);
//! `struct bpf_sk_lookup` 72 bytes (`sk` 0, `family` 8, `protocol` 12,
//! `remote_ip4` 16, `remote_ip6` 20, `remote_port` 36, `local_ip4` 40,
//! `local_ip6` 44, `local_port` 60, `ingress_ifindex` 64); `struct
//! bpf_sock_addr` 72 bytes (`user_ip6` 8, `msg_src_ip6` 44, `sk` 64);
//! `struct bpf_sockopt` 40 bytes (`sk` 0, `optval` 8, `optval_end` 16);
//! `struct bpf_sysctl` 8 bytes (`write` 0, `file_pos` 4);
//! `struct bpf_sock_ops` 224 bytes (`sk` 184, `skb_data` 192,
//! `skb_data_end` 200, `skb_hwtstamp` 216); `struct bpf_sock` 80 bytes
//! (`dst_port` 48); `struct sk_reuseport_md` 56 bytes (`hash` 32); `struct
//! xdp_md` 24 bytes (`data` 0, `data_end` 4, `data_meta` 8); `struct
//! bpf_nf_ctx` 16 bytes (`state` 0, `skb` 8); `struct bpf_cgroup_dev_ctx`
//! 12 bytes; `struct bpf_perf_event_data` 184 bytes on x86-64
//! (`sample_period` 168).

use core::{
    mem::MaybeUninit,
    ptr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
};

use super::*;

/// `progs/verifier_ctx.c:12` and `:26`, `context_stores_via_bpf_atomic`
/// ("context stores via BPF_ATOMIC") and `make_ptr_to_ctx_unusable`
/// ("arithmetic ops make PTR_TO_CTX unusable"): a 4-byte atomic add of `w0`
/// into `mark` (8) of the `tc` context, and `r1 += offsetof(struct __sk_buff,
/// data) - offsetof(struct __sk_buff, mark)` (76 - 8) before the 4-byte load
/// at `mark` through the moved pointer. `__failure __msg("BPF_ATOMIC stores
/// into R1 ctx is not allowed")` and `__failure __msg("dereference of
/// modified ctx ptr")`: the kernel ends both loads.
const _: () = {
    #[inline(never)]
    fn context_stores_via_bpf_atomic(context: &mut [u8; 192]) -> u64 {
        let r0: u64 = 0;
        // SAFETY: the atomic adds `w0` to the 4 bytes of `mark`.
        unsafe {
            AtomicU32::from_ptr(context.as_mut_ptr().wrapping_add(8).cast())
        }
        .fetch_add(low32(r0), Relaxed);
        r0
    }

    #[inline(never)]
    fn make_ptr_to_ctx_unusable(context: &[u8; 192]) -> u64 {
        let mut r1 = context.as_ptr();
        r1 = r1.wrapping_add(76 - 8);
        load32(r1, 8)
    }

    breaks!(
        context_stores_via_bpf_atomic,
        make_ptr_to_ctx_unusable,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ctx.c:42` to `:104`, "pass unmodified ctx pointer to
/// helper" and "pass modified ctx pointer to helper, 1" to "3": the `tc`
/// context goes to `bpf_csum_update` unmoved, moved by -612, and moved by
/// `len & 4`; the context of a `socket` program goes to
/// `bpf_get_socket_cookie` moved by -612. `__success __retval(0)`,
/// `__failure __msg("negative offset ctx ptr R1 off=-612 disallowed")`
/// (twice) and `__failure __msg("variable ctx access var_off=(0x0;
/// 0x4)")`: the kernel loads the first program and ends the load of the
/// other three.
const _: () = {
    #[inline(never)]
    fn unmodified_ctx_pointer_to_helper(context: *const u8) -> u64 {
        let r2: u64 = 0;
        bpf_csum_update(context, low32(r2));
        0
    }

    #[inline(never)]
    fn ctx_pointer_to_helper_1(context: *const u8) -> u64 {
        let r1 = context.wrapping_offset(-612);
        let r2: u64 = 0;
        bpf_csum_update(r1, low32(r2));
        0
    }

    #[inline(never)]
    fn ctx_pointer_to_helper_2(context: *const u8) -> u64 {
        let r1 = context.wrapping_offset(-612);
        bpf_get_socket_cookie(r1);
        0
    }

    #[inline(never)]
    fn ctx_pointer_to_helper_3(context: &[u8; 192]) -> u64 {
        let mut r1 = context.as_ptr();
        let mut r3 = load32(r1, 0);
        r3 &= 4;
        r1 = r1.wrapping_add(offset(r3));
        let r2: u64 = 0;
        bpf_csum_update(r1, low32(r2));
        0
    }

    holds!(unmodified_ctx_pointer_to_helper => [LinuxSafe, XDP]);
    breaks!(
        ctx_pointer_to_helper_1,
        ctx_pointer_to_helper_2,
        ctx_pointer_to_helper_3,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ctx.c:106` to `:222`, "pass ctx or null check, 1: ctx" to
/// "8: null (bind)": `bpf_get_netns_cookie` of a `cgroup/sendmsg6`,
/// `cgroup/connect4` or `cgroup/post_bind4` program takes the unmoved
/// context, null, 1 and the context moved by -612, and
/// `bpf_get_socket_cookie` of a `cgroup/post_bind4` program takes the
/// context and null. `__success` for the context and the nulls of
/// `bpf_get_netns_cookie` and the context of `bpf_get_socket_cookie`;
/// `__failure __msg("R1 type=scalar expected=ctx")` for 1 and for the null
/// of `bpf_get_socket_cookie`, and `__failure __msg("negative offset ctx ptr
/// R1 off=-612 disallowed")`: the kernel loads five programs and ends the
/// load of three.
const _: () = {
    #[inline(never)]
    fn or_null_check_1_ctx(context: *const u8) -> u64 {
        bpf_get_netns_cookie(context);
        0
    }

    #[inline(never)]
    fn or_null_check_2_null() -> u64 {
        let r1: u64 = 0;
        bpf_get_netns_cookie(ptr::with_exposed_provenance(offset(r1)));
        0
    }

    #[inline(never)]
    fn or_null_check_3_1() -> u64 {
        let r1: u64 = 1;
        bpf_get_netns_cookie(ptr::with_exposed_provenance(offset(r1)));
        0
    }

    #[inline(never)]
    fn null_check_4_ctx_const(context: *const u8) -> u64 {
        let r1 = context.wrapping_offset(-612);
        bpf_get_netns_cookie(r1);
        0
    }

    #[inline(never)]
    fn null_check_5_null_connect() -> u64 {
        let r1: u64 = 0;
        bpf_get_netns_cookie(ptr::with_exposed_provenance(offset(r1)));
        0
    }

    #[inline(never)]
    fn null_check_6_null_bind() -> u64 {
        let r1: u64 = 0;
        bpf_get_netns_cookie(ptr::with_exposed_provenance(offset(r1)));
        0
    }

    #[inline(never)]
    fn null_check_7_ctx_bind(context: *const u8) -> u64 {
        bpf_get_socket_cookie(context);
        0
    }

    #[inline(never)]
    fn null_check_8_null_bind() -> u64 {
        let r1: u64 = 0;
        bpf_get_socket_cookie(ptr::with_exposed_provenance(offset(r1)));
        0
    }

    holds!(
        or_null_check_1_ctx,
        or_null_check_2_null,
        null_check_5_null_connect,
        null_check_6_null_bind,
        null_check_7_ctx_bind,
        => [LinuxSafe, XDP]
    );
    breaks!(
        or_null_check_3_1,
        null_check_4_ctx_const,
        null_check_8_null_bind,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ctx.c:224` to `:247`, the nine `narrow_load` programs
/// ("narrow load on field sk of bpf_sockopt" to "narrow load on field
/// skb_hwtstamp of bpf_sock_ops"): a 4-byte load at `offsetof(struct ctx,
/// field) + 4`, the upper half of an 8-byte pointer field, of `sk` (4),
/// `optval` (12) and `optval_end` (20) of a `cgroup/getsockopt` program,
/// `sk` (172) of a `tc` program, `sk` (68) of a `cgroup/bind4` program, and
/// `sk` (188), `skb_data` (196), `skb_data_end` (204) and `skb_hwtstamp`
/// (220) of a `sockops` program. `__failure __msg("invalid bpf_context
/// access")`: the kernel ends each load at the load.
const _: () = {
    #[inline(never)]
    fn invalid_narrow_loadbpf_sockoptsk() -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sockoptoptval() -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sockoptoptval_end() -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn invalid_narrow_load__sk_buffsk() -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sock_addrsk() -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sock_opssk() -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sock_opsskb_data() -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sock_opsskb_data_end() -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sock_opsskb_hwtstamp() -> u64 {
        let _r1 = ended();
        0
    }

    breaks!(
        invalid_narrow_loadbpf_sockoptsk,
        invalid_narrow_loadbpf_sockoptoptval,
        invalid_narrow_loadbpf_sockoptoptval_end,
        invalid_narrow_load__sk_buffsk,
        invalid_narrow_loadbpf_sock_addrsk,
        invalid_narrow_loadbpf_sock_opssk,
        invalid_narrow_loadbpf_sock_opsskb_data,
        invalid_narrow_loadbpf_sock_opsskb_data_end,
        invalid_narrow_loadbpf_sock_opsskb_hwtstamp,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ctx.c:249` to `:296`, the two `unaligned_access` programs
/// ("unaligned access on field data of __sk_buff", "... skb of bpf_nf_ctx")
/// and the five `padding_access` programs ("access on bpf_sock_addr padding
/// after msg_src_ip6[3]" to "access on sk_reuseport_md padding after
/// hash"): a load of the full field width at `offsetof(struct ctx, field) +
/// 1`, 4 bytes at 77 of a `flow_dissector` program and 8 bytes at 9 of a
/// `netfilter` program; and a load at `offsetofend(struct ctx,
/// prev_field)`, 4 bytes at 60 of a `cgroup/bind4` program, 2 bytes at 38
/// of a `sk_lookup` program (the 16 bits `struct bpf_sk_lookup` keeps
/// after `remote_port`), 2 bytes at 181 of a `tc` program, 2 bytes at 50 of
/// a `cgroup/post_bind4` program and 4 bytes at 36 of an `sk_reuseport`
/// program. `__failure __msg("invalid bpf_context access")` for each but
/// `bpf_sk_lookup`, `__success` for it: the kernel loads the `sk_lookup`
/// program and ends the load of the other six at the load.
const _: () = {
    #[inline(never)]
    #[allow(non_snake_case)]
    fn unaligned_ctx_access___sk_buffdata() -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn unaligned_ctx_access_bpf_nf_ctxskb() -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn padding_ctx_access_bpf_sock_addr() -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn padding_ctx_access_bpf_sk_lookup(context: &[u8; 72]) -> u64 {
        let _r1 = load16(context.as_ptr(), 38);
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn padding_ctx_access___sk_buff() -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn padding_ctx_access_bpf_sock() -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn padding_ctx_access_sk_reuseport_md() -> u64 {
        let _r1 = ended();
        0
    }

    holds!(padding_ctx_access_bpf_sk_lookup => [LinuxSafe, XDP]);
    breaks!(
        unaligned_ctx_access___sk_buffdata,
        unaligned_ctx_access_bpf_nf_ctxskb,
        padding_ctx_access_bpf_sock_addr,
        padding_ctx_access___sk_buff,
        padding_ctx_access_bpf_sock,
        padding_ctx_access_sk_reuseport_md,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ctx.c:298` to `:407`, the direct accesses of a `syscall`
/// program to its context ("syscall: write to ctx with fixed offset" to
/// "syscall: unaligned write ctx with variable offset"): 4-byte stores at
/// 0 and 4, a 4-byte load at 4, a load and a store at the unaligned 2, and
/// loads and stores at `bpf_get_prandom_u32() & 0xfc`, plus 2 for the
/// unaligned pair. `__success`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn syscall_ctx_fixed_off_write(context: &mut [u8; 65535]) -> u64 {
        let p = context.as_mut_ptr();
        store32(p, 0, 0);
        store32(p, 4, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_fixed_off_read(context: &[u8; 65535]) -> u64 {
        let p = context.as_ptr();
        let _val = load32(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_unaligned_fixed_off_read(context: &[u8; 65535]) -> u64 {
        let p = context.as_ptr();
        let _val = load32(p, 2);
        0
    }

    #[inline(never)]
    fn syscall_ctx_unaligned_fixed_off_write(context: &mut [u8; 65535]) -> u64 {
        let p = context.as_mut_ptr();
        store32(p, 2, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_var_off_read(context: &[u8; 65535], random: u32) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_ptr();
        off &= 0xfc;
        p = p.wrapping_add(offset(off));
        let _val = load32(p, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_var_off_write(
        context: &mut [u8; 65535],
        random: u32,
    ) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_mut_ptr();
        off &= 0xfc;
        p = p.wrapping_add(offset(off));
        store32(p, 0, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_unaligned_var_off_read(
        context: &[u8; 65535],
        random: u32,
    ) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_ptr();
        off &= 0xfc;
        off += 2;
        p = p.wrapping_add(offset(off));
        let _val = load32(p, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_unaligned_var_off_write(
        context: &mut [u8; 65535],
        random: u32,
    ) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_mut_ptr();
        off &= 0xfc;
        off += 2;
        p = p.wrapping_add(offset(off));
        store32(p, 0, 0);
        0
    }

    holds!(
        syscall_ctx_fixed_off_write,
        syscall_ctx_fixed_off_read,
        syscall_ctx_unaligned_fixed_off_read,
        syscall_ctx_unaligned_fixed_off_write,
        syscall_ctx_var_off_read,
        syscall_ctx_var_off_write,
        syscall_ctx_unaligned_var_off_read,
        syscall_ctx_unaligned_var_off_write,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ctx.c:409` to `:464`, the direct accesses of a `syscall`
/// program the kernel bounds out ("syscall: reject ctx access past U16_MAX
/// with fixed offset", "... with variable offset", "syscall: reject negative
/// variable offset ctx access", "syscall: reject unbounded variable offset
/// ctx access"): a 4-byte load at 65535, at `(bpf_get_prandom_u32() &
/// 0xffff) + 1`, at `-(bpf_get_prandom_u32() & 4)`, and at `(u32)
/// bpf_get_prandom_u32() << 2`. `__failure` with `__msg("outside of the
/// allowed memory range")` (twice), `__msg("min value is negative")` and
/// `__msg("unbounded memory access")`: the kernel ends each load.
const _: () = {
    #[inline(never)]
    fn syscall_ctx_u16_max_fixed_off(context: &[u8; 65535]) -> u64 {
        let mut p = context.as_ptr();
        p = p.wrapping_add(65535);
        let _val = load32(p, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_u16_max_var_off(context: &[u8; 65535], random: u32) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_ptr();
        off &= 0xffff;
        off += 1;
        p = p.wrapping_add(offset(off));
        let _val = load32(p, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_neg_var_off(context: &[u8; 65535], random: u32) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_ptr();
        off &= 4;
        p = p.wrapping_sub(offset(off));
        load32(p, 0)
    }

    #[inline(never)]
    fn syscall_ctx_unbounded_var_off(
        context: &[u8; 65535],
        random: u32,
    ) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_ptr();
        off <<= 2;
        p = p.wrapping_add(offset(off));
        load32(p, 0)
    }

    breaks!(
        syscall_ctx_u16_max_fixed_off,
        syscall_ctx_u16_max_var_off,
        syscall_ctx_neg_var_off,
        syscall_ctx_unbounded_var_off,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ctx.c:466` to `:628`, the `syscall` context handed to
/// helpers ("syscall: helper read ctx with fixed offset" to "syscall: helper
/// write zero-sized ctx access"): 4 bytes at 4, at the unaligned 2, at
/// `bpf_get_prandom_u32() & 0xfc` and at that plus 2, read by `bpf_strncmp`
/// against the `.rodata` string `ctx_strncmp_target` ("ctx") and written by
/// `bpf_probe_read_kernel`, and the unmoved context as the 0 bytes of the
/// `data` of `bpf_snprintf` and the `dst` of `bpf_probe_read_kernel`; then
/// the regions past the 65535 bytes ("syscall: reject helper read ctx past
/// U16_MAX with fixed offset" to "... write ... with variable offset"): 4
/// bytes at 65535 and at `(bpf_get_prandom_u32() & 0xffff) + 1`. `__success`
/// for the ten programs inside the 65535 bytes, `__failure
/// __msg("outside of the allowed memory range")` for the four past them:
/// the kernel loads the ten and ends the load of the four.
const _: () = {
    #[inline(never)]
    fn syscall_ctx_helper_fixed_off_read(
        context: &[u8; 65535],
        ctx_strncmp_target: &[u8; 4],
    ) -> u64 {
        let mut p = context.as_ptr();
        p = p.wrapping_add(4);
        bpf_strncmp(p, 4, ctx_strncmp_target.as_ptr()).cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_fixed_off_write(context: &mut [u8; 65535]) -> u64 {
        let mut p = context.as_mut_ptr();
        p = p.wrapping_add(4);
        bpf_probe_read_kernel(p, 4, ptr::null()).cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_unaligned_fixed_off_read(
        context: &[u8; 65535],
        ctx_strncmp_target: &[u8; 4],
    ) -> u64 {
        let mut p = context.as_ptr();
        p = p.wrapping_add(2);
        bpf_strncmp(p, 4, ctx_strncmp_target.as_ptr()).cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_unaligned_fixed_off_write(
        context: &mut [u8; 65535],
    ) -> u64 {
        let mut p = context.as_mut_ptr();
        p = p.wrapping_add(2);
        bpf_probe_read_kernel(p, 4, ptr::null()).cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_var_off_read(
        context: &[u8; 65535],
        ctx_strncmp_target: &[u8; 4],
        random: u32,
    ) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_ptr();
        off &= 0xfc;
        p = p.wrapping_add(offset(off));
        bpf_strncmp(p, 4, ctx_strncmp_target.as_ptr()).cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_var_off_write(
        context: &mut [u8; 65535],
        random: u32,
    ) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_mut_ptr();
        off &= 0xfc;
        p = p.wrapping_add(offset(off));
        bpf_probe_read_kernel(p, 4, ptr::null()).cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_unaligned_var_off_read(
        context: &[u8; 65535],
        ctx_strncmp_target: &[u8; 4],
        random: u32,
    ) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_ptr();
        off &= 0xfc;
        off += 2;
        p = p.wrapping_add(offset(off));
        bpf_strncmp(p, 4, ctx_strncmp_target.as_ptr()).cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_unaligned_var_off_write(
        context: &mut [u8; 65535],
        random: u32,
    ) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_mut_ptr();
        off &= 0xfc;
        off += 2;
        p = p.wrapping_add(offset(off));
        bpf_probe_read_kernel(p, 4, ptr::null()).cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_u16_max_fixed_off_read(
        context: &[u8; 65535],
        ctx_strncmp_target: &[u8; 4],
    ) -> u64 {
        let mut p = context.as_ptr();
        p = p.wrapping_add(65535);
        bpf_strncmp(p, 4, ctx_strncmp_target.as_ptr()).cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_u16_max_fixed_off_write(
        context: &mut [u8; 65535],
    ) -> u64 {
        let mut p = context.as_mut_ptr();
        p = p.wrapping_add(65535);
        bpf_probe_read_kernel(p, 4, ptr::null()).cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_u16_max_var_off_read(
        context: &[u8; 65535],
        ctx_strncmp_target: &[u8; 4],
        random: u32,
    ) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_ptr();
        off &= 0xffff;
        off += 1;
        p = p.wrapping_add(offset(off));
        bpf_strncmp(p, 4, ctx_strncmp_target.as_ptr()).cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_u16_max_var_off_write(
        context: &mut [u8; 65535],
        random: u32,
    ) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_mut_ptr();
        off &= 0xffff;
        off += 1;
        p = p.wrapping_add(offset(off));
        bpf_probe_read_kernel(p, 4, ptr::null()).cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_zero_sized_read(
        context: &[u8; 65535],
        ctx_snprintf_fmt: &[u8; 1],
    ) -> u64 {
        bpf_snprintf(
            ptr::null_mut(),
            0,
            ctx_snprintf_fmt.as_ptr(),
            context.as_ptr().cast(),
            0,
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_zero_sized_write(context: &mut [u8; 65535]) -> u64 {
        bpf_probe_read_kernel(context.as_mut_ptr(), 0, ptr::null())
            .cast_unsigned()
    }

    holds!(
        syscall_ctx_helper_fixed_off_read,
        syscall_ctx_helper_fixed_off_write,
        syscall_ctx_helper_unaligned_fixed_off_read,
        syscall_ctx_helper_unaligned_fixed_off_write,
        syscall_ctx_helper_var_off_read,
        syscall_ctx_helper_var_off_write,
        syscall_ctx_helper_unaligned_var_off_read,
        syscall_ctx_helper_unaligned_var_off_write,
        syscall_ctx_helper_zero_sized_read,
        syscall_ctx_helper_zero_sized_write,
        => [LinuxSafe, XDP]
    );
    breaks!(
        syscall_ctx_helper_u16_max_fixed_off_read,
        syscall_ctx_helper_u16_max_fixed_off_write,
        syscall_ctx_helper_u16_max_var_off_read,
        syscall_ctx_helper_u16_max_var_off_write,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ctx.c:630` to `:717`, the `syscall` context handed to
/// the kfunc `bpf_kfunc_call_test_mem_len_pass1` ("syscall: kfunc access
/// ctx with fixed offset" to "syscall: kfunc access zero-sized ctx"): 4
/// bytes at 4, at `bpf_get_prandom_u32() & 0xfc`, at 2 and at that plus 2,
/// then past the 65535 bytes at 65535 and at `(bpf_get_prandom_u32() &
/// 0xffff) + 1`, and 0 bytes at the unmoved context. `__success` for the
/// five inside, `__failure __msg("outside of the allowed memory range")`
/// for the two past: the kernel loads the five and ends the load of the
/// two.
const _: () = {
    #[inline(never)]
    fn syscall_ctx_kfunc_fixed_off(context: &mut [u8; 65535]) -> u64 {
        let mut p = context.as_mut_ptr();
        p = p.wrapping_add(4);
        bpf_kfunc_call_test_mem_len_pass1(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_kfunc_var_off(
        context: &mut [u8; 65535],
        random: u32,
    ) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_mut_ptr();
        off &= 0xfc;
        p = p.wrapping_add(offset(off));
        bpf_kfunc_call_test_mem_len_pass1(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_kfunc_unaligned_fixed_off(context: &mut [u8; 65535]) -> u64 {
        let mut p = context.as_mut_ptr();
        p = p.wrapping_add(2);
        bpf_kfunc_call_test_mem_len_pass1(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_kfunc_unaligned_var_off(
        context: &mut [u8; 65535],
        random: u32,
    ) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_mut_ptr();
        off &= 0xfc;
        off += 2;
        p = p.wrapping_add(offset(off));
        bpf_kfunc_call_test_mem_len_pass1(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_kfunc_u16_max_fixed_off(context: &mut [u8; 65535]) -> u64 {
        let mut p = context.as_mut_ptr();
        p = p.wrapping_add(65535);
        bpf_kfunc_call_test_mem_len_pass1(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_kfunc_u16_max_var_off(
        context: &mut [u8; 65535],
        random: u32,
    ) -> u64 {
        let mut off = u64::from(random);
        let mut p = context.as_mut_ptr();
        off &= 0xffff;
        off += 1;
        p = p.wrapping_add(offset(off));
        bpf_kfunc_call_test_mem_len_pass1(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_kfunc_zero_sized(context: &mut [u8; 65535]) -> u64 {
        bpf_kfunc_call_test_mem_len_pass1(context.as_mut_ptr(), 0);
        0
    }

    holds!(
        syscall_ctx_kfunc_fixed_off,
        syscall_ctx_kfunc_var_off,
        syscall_ctx_kfunc_unaligned_fixed_off,
        syscall_ctx_kfunc_unaligned_var_off,
        syscall_ctx_kfunc_zero_sized,
        => [LinuxSafe, XDP]
    );
    breaks!(
        syscall_ctx_kfunc_u16_max_fixed_off,
        syscall_ctx_kfunc_u16_max_var_off,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ctx.c:728` to `:860`, the twelve `no_rewrite_ctx_access`
/// programs of each program type whose context the kernel reads in place
/// (`kprobe`, `tracepoint`, `raw_tp`, `raw_tracepoint.w`,
/// `fentry/bpf_modify_return_test`, `cgroup/dev`, `netfilter`): a load at
/// the fixed offset, through the context moved by `bpf_get_prandom_u32() &
/// 4` and by -612; the context moved by the fixed offset and by the
/// variable one handed to `bpf_strncmp` and `bpf_probe_read_kernel`, the
/// unmoved context as the 0 bytes of `bpf_snprintf` and
/// `bpf_probe_read_kernel`; and the same three to the kfunc
/// `bpf_kfunc_call_test_mem_len_pass1`. Each row spells one program type:
/// its line, the size of its context (`struct pt_regs` 168 bytes, the 2048
/// bytes of `PERF_MAX_TRACE_SIZE`, the 96 bytes of 12 raw tracepoint
/// arguments, the 16 bytes of the two arguments of
/// `bpf_modify_return_test`, `struct bpf_cgroup_dev_ctx` 12 bytes, `struct
/// bpf_nf_ctx` 16 bytes), the fixed offset (`offsetof(struct bpf_nf_ctx,
/// skb)` for `netfilter`), the load of `load_t`, then the twelve names.
/// `__success` for the fixed load; `__failure` with `__msg("variable ctx
/// access var_off=")`, `__msg("invalid bpf_context access")`,
/// `__msg("dereference of modified ctx ptr")`, `__msg("R4 type=ctx
/// expected=fp")` and `__msg("R1 type=ctx expected=fp")` for the other
/// eleven: the kernel loads the first program of each row and ends the
/// load of the other eleven.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro no_rewrite_ctx_access($(
        $line:literal [$size:literal] $off:literal $load:ident:
            $fixed:ident, $var:ident, $neg:ident,
            $helper_read_fixed:ident, $helper_write_fixed:ident,
            $helper_read_var:ident, $helper_write_var:ident,
            $helper_read_zero:ident, $helper_write_zero:ident,
            $kfunc_fixed:ident, $kfunc_var:ident, $kfunc_zero:ident;
    )+) {
        $(
            #[inline(never)]
            fn $fixed(context: &[u8; $size]) -> u64 {
                let p = context.as_ptr();
                let _val = $load(p, $off);
                0
            }

            #[inline(never)]
            fn $var(context: &[u8; $size], random: u32) -> u64 {
                let mut off_var = u64::from(random);
                let mut p = context.as_ptr();
                off_var &= 4;
                p = p.wrapping_add(offset(off_var));
                $load(p, 0)
            }

            #[inline(never)]
            fn $neg(context: &[u8; $size]) -> u64 {
                let mut p = context.as_ptr();
                p = p.wrapping_sub(612);
                $load(p, 0)
            }

            #[inline(never)]
            fn $helper_read_fixed(
                context: &[u8; $size],
                ctx_strncmp_target: &[u8; 4],
            ) -> u64 {
                let mut p = context.as_ptr();
                p = p.wrapping_add($off);
                bpf_strncmp(p, 4, ctx_strncmp_target.as_ptr()).cast_unsigned()
            }

            #[inline(never)]
            fn $helper_write_fixed(context: &mut [u8; $size]) -> u64 {
                let mut p = context.as_mut_ptr();
                p = p.wrapping_add($off);
                bpf_probe_read_kernel(p, 4, ptr::null()).cast_unsigned()
            }

            #[inline(never)]
            fn $helper_read_var(
                context: &[u8; $size],
                ctx_strncmp_target: &[u8; 4],
                random: u32,
            ) -> u64 {
                let mut off_var = u64::from(random);
                let mut p = context.as_ptr();
                off_var &= 4;
                p = p.wrapping_add(offset(off_var));
                bpf_strncmp(p, 4, ctx_strncmp_target.as_ptr()).cast_unsigned()
            }

            #[inline(never)]
            fn $helper_write_var(
                context: &mut [u8; $size],
                random: u32,
            ) -> u64 {
                let mut off_var = u64::from(random);
                let mut p = context.as_mut_ptr();
                off_var &= 4;
                p = p.wrapping_add(offset(off_var));
                bpf_probe_read_kernel(p, 4, ptr::null()).cast_unsigned()
            }

            #[inline(never)]
            fn $helper_read_zero(
                context: &[u8; $size],
                ctx_snprintf_fmt: &[u8; 1],
            ) -> u64 {
                bpf_snprintf(
                    ptr::null_mut(),
                    0,
                    ctx_snprintf_fmt.as_ptr(),
                    context.as_ptr().cast(),
                    0,
                )
                .cast_unsigned()
            }

            #[inline(never)]
            fn $helper_write_zero(context: &mut [u8; $size]) -> u64 {
                bpf_probe_read_kernel(context.as_mut_ptr(), 0, ptr::null())
                    .cast_unsigned()
            }

            #[inline(never)]
            fn $kfunc_fixed(context: &mut [u8; $size]) -> u64 {
                let mut p = context.as_mut_ptr();
                p = p.wrapping_add($off);
                bpf_kfunc_call_test_mem_len_pass1(p, 4);
                0
            }

            #[inline(never)]
            fn $kfunc_var(context: &mut [u8; $size], random: u32) -> u64 {
                let mut off_var = u64::from(random);
                let mut p = context.as_mut_ptr();
                off_var &= 4;
                p = p.wrapping_add(offset(off_var));
                bpf_kfunc_call_test_mem_len_pass1(p, 4);
                0
            }

            #[inline(never)]
            fn $kfunc_zero(context: &mut [u8; $size]) -> u64 {
                bpf_kfunc_call_test_mem_len_pass1(context.as_mut_ptr(), 0);
                0
            }

            holds!($fixed => [LinuxSafe, XDP]);
            breaks!(
                $var,
                $neg,
                $helper_read_fixed,
                $helper_write_fixed,
                $helper_read_var,
                $helper_write_var,
                $helper_read_zero,
                $helper_write_zero,
                $kfunc_fixed,
                $kfunc_var,
                $kfunc_zero,
                => [LinuxSafe, XDP]
            );
        )+
    }

    no_rewrite_ctx_access! {
        854 [168] 8 load64:
            no_rewrite_kprobe_fixed, no_rewrite_kprobe_var,
            no_rewrite_kprobe_neg, no_rewrite_kprobe_helper_read_fixed,
            no_rewrite_kprobe_helper_write_fixed,
            no_rewrite_kprobe_helper_read_var,
            no_rewrite_kprobe_helper_write_var,
            no_rewrite_kprobe_helper_read_zero,
            no_rewrite_kprobe_helper_write_zero,
            no_rewrite_kprobe_kfunc_fixed, no_rewrite_kprobe_kfunc_var,
            no_rewrite_kprobe_kfunc_zero;
        855 [2048] 8 load64:
            no_rewrite_tp_fixed, no_rewrite_tp_var, no_rewrite_tp_neg,
            no_rewrite_tp_helper_read_fixed, no_rewrite_tp_helper_write_fixed,
            no_rewrite_tp_helper_read_var, no_rewrite_tp_helper_write_var,
            no_rewrite_tp_helper_read_zero, no_rewrite_tp_helper_write_zero,
            no_rewrite_tp_kfunc_fixed, no_rewrite_tp_kfunc_var,
            no_rewrite_tp_kfunc_zero;
        856 [96] 8 load64:
            no_rewrite_raw_tp_fixed, no_rewrite_raw_tp_var,
            no_rewrite_raw_tp_neg, no_rewrite_raw_tp_helper_read_fixed,
            no_rewrite_raw_tp_helper_write_fixed,
            no_rewrite_raw_tp_helper_read_var,
            no_rewrite_raw_tp_helper_write_var,
            no_rewrite_raw_tp_helper_read_zero,
            no_rewrite_raw_tp_helper_write_zero,
            no_rewrite_raw_tp_kfunc_fixed, no_rewrite_raw_tp_kfunc_var,
            no_rewrite_raw_tp_kfunc_zero;
        857 [96] 8 load64:
            no_rewrite_raw_tp_w_fixed, no_rewrite_raw_tp_w_var,
            no_rewrite_raw_tp_w_neg, no_rewrite_raw_tp_w_helper_read_fixed,
            no_rewrite_raw_tp_w_helper_write_fixed,
            no_rewrite_raw_tp_w_helper_read_var,
            no_rewrite_raw_tp_w_helper_write_var,
            no_rewrite_raw_tp_w_helper_read_zero,
            no_rewrite_raw_tp_w_helper_write_zero,
            no_rewrite_raw_tp_w_kfunc_fixed, no_rewrite_raw_tp_w_kfunc_var,
            no_rewrite_raw_tp_w_kfunc_zero;
        858 [16] 8 load64:
            no_rewrite_fentry_fixed, no_rewrite_fentry_var,
            no_rewrite_fentry_neg, no_rewrite_fentry_helper_read_fixed,
            no_rewrite_fentry_helper_write_fixed,
            no_rewrite_fentry_helper_read_var,
            no_rewrite_fentry_helper_write_var,
            no_rewrite_fentry_helper_read_zero,
            no_rewrite_fentry_helper_write_zero,
            no_rewrite_fentry_kfunc_fixed, no_rewrite_fentry_kfunc_var,
            no_rewrite_fentry_kfunc_zero;
        859 [12] 4 load32:
            no_rewrite_cgroup_dev_fixed, no_rewrite_cgroup_dev_var,
            no_rewrite_cgroup_dev_neg,
            no_rewrite_cgroup_dev_helper_read_fixed,
            no_rewrite_cgroup_dev_helper_write_fixed,
            no_rewrite_cgroup_dev_helper_read_var,
            no_rewrite_cgroup_dev_helper_write_var,
            no_rewrite_cgroup_dev_helper_read_zero,
            no_rewrite_cgroup_dev_helper_write_zero,
            no_rewrite_cgroup_dev_kfunc_fixed, no_rewrite_cgroup_dev_kfunc_var,
            no_rewrite_cgroup_dev_kfunc_zero;
        860 [16] 8 load64:
            no_rewrite_netfilter_fixed, no_rewrite_netfilter_var,
            no_rewrite_netfilter_neg, no_rewrite_netfilter_helper_read_fixed,
            no_rewrite_netfilter_helper_write_fixed,
            no_rewrite_netfilter_helper_read_var,
            no_rewrite_netfilter_helper_write_var,
            no_rewrite_netfilter_helper_read_zero,
            no_rewrite_netfilter_helper_write_zero,
            no_rewrite_netfilter_kfunc_fixed, no_rewrite_netfilter_kfunc_var,
            no_rewrite_netfilter_kfunc_zero;
    }
};

/// `progs/verifier_ctx_sk_msg.c:8` to `:122`, the valid loads of `struct
/// sk_msg_md` ("valid access family in SK_MSG" to "valid access size in
/// SK_MSG"): 4 bytes of `family` (16), `remote_ip4` (20), `local_ip4` (24),
/// `remote_port` (60), `local_port` (64) and `size` (68), each returned;
/// and the four words of `remote_ip6` (28 to 40) and of `local_ip6` (44 to
/// 56), at the offsets of `struct sk_msg_md` in an `sk_skb` program, whose
/// context `struct __sk_buff` holds `vlan_proto`, `priority`,
/// `ingress_ifindex`, `ifindex`, `tc_index` and `cb[0]` to `cb[2]` there.
/// `__success`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn access_family_in_sk_msg(context: &[u8; 80]) -> u64 {
        load32(context.as_ptr(), 16)
    }

    #[inline(never)]
    fn remote_ip4_in_sk_msg(context: &[u8; 80]) -> u64 {
        load32(context.as_ptr(), 20)
    }

    #[inline(never)]
    fn local_ip4_in_sk_msg(context: &[u8; 80]) -> u64 {
        load32(context.as_ptr(), 24)
    }

    #[inline(never)]
    fn remote_port_in_sk_msg(context: &[u8; 80]) -> u64 {
        load32(context.as_ptr(), 60)
    }

    #[inline(never)]
    fn local_port_in_sk_msg(context: &[u8; 80]) -> u64 {
        load32(context.as_ptr(), 64)
    }

    #[inline(never)]
    fn remote_ip6_in_sk_msg(context: &[u8; 192]) -> u64 {
        let r1 = context.as_ptr();
        let _r0 = load32(r1, 28);
        let _r0 = load32(r1, 32);
        let _r0 = load32(r1, 36);
        load32(r1, 40)
    }

    #[inline(never)]
    fn local_ip6_in_sk_msg(context: &[u8; 192]) -> u64 {
        let r1 = context.as_ptr();
        let _r0 = load32(r1, 44);
        let _r0 = load32(r1, 48);
        let _r0 = load32(r1, 52);
        load32(r1, 56)
    }

    #[inline(never)]
    fn access_size_in_sk_msg(context: &[u8; 80]) -> u64 {
        load32(context.as_ptr(), 68)
    }

    holds!(
        access_family_in_sk_msg,
        remote_ip4_in_sk_msg,
        local_ip4_in_sk_msg,
        remote_port_in_sk_msg,
        local_port_in_sk_msg,
        remote_ip6_in_sk_msg,
        local_ip6_in_sk_msg,
        access_size_in_sk_msg,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ctx_sk_msg.c:124` to `:163`, "invalid 64B read of size in
/// SK_MSG", "invalid read past end of SK_MSG" and "invalid read offset in
/// SK_MSG": an 8-byte load of the 4-byte `size` (68), a 4-byte load at
/// `offsetof(struct sk_msg_md, size) + 4` (72, the 8-byte `sk`), and a
/// 4-byte load at `offsetof(struct sk_msg_md, family) + 1` (17), the first
/// and the third under `BPF_F_ANY_ALIGNMENT`. `__failure
/// __msg("invalid bpf_context access")`: the kernel ends each load at the
/// load.
const _: () = {
    #[inline(never)]
    fn of_size_in_sk_msg() -> u64 {
        ended()
    }

    #[inline(never)]
    fn past_end_of_sk_msg() -> u64 {
        ended()
    }

    #[inline(never)]
    fn read_offset_in_sk_msg() -> u64 {
        ended()
    }

    breaks!(
        of_size_in_sk_msg,
        past_end_of_sk_msg,
        read_offset_in_sk_msg,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ctx_sk_msg.c:165` to `:226`, "direct packet read for
/// SK_MSG", "direct packet write for SK_MSG" and "overlapping checks for
/// direct packet access SK_MSG": the 8-byte `data` and `data_end` of
/// `struct sk_msg_md` bound the message, and past `data + 8 <= data_end`
/// the program loads the first byte, stores the low byte of `data` there,
/// and past `data + 6 <= data_end` as well loads 2 bytes at 6. `__success`:
/// the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn packet_read_for_sk_msg(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn packet_write_for_sk_msg(packet: &mut [u8]) -> u64 {
        let r2 = packet.as_mut_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            store8(r2, 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn direct_packet_access_sk_msg(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 && 6 <= r3 {
            let _r0 = load16(r2, 6);
        }
        0
    }

    holds!(
        packet_read_for_sk_msg,
        packet_write_for_sk_msg,
        direct_packet_access_sk_msg,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ctx_ptr_param.c:12` to `:66` and
/// `progs/verifier_btf_ctx_access.c:8` to `:77`: the 8-byte load of the
/// first argument of `bpf_fentry_test_ppvoid(void **)`,
/// `bpf_fentry_test_pppvoid(void ***)`, `bpf_fentry_test_ppfile(struct file
/// **)` and of the `fexit` program of `bpf_fexit_test_ret_ppfile`, which
/// the kernel reads as a scalar (`__msg("R1=ctx() R2=scalar()")`); the
/// 8-byte load of the second argument (`int *`, 8) of
/// `bpf_modify_return_test`, of the first (`u32 *`) of `bpf_fentry_test9`
/// and of the first (`const void *`) of `bpf_fentry_test10`; and the 4-,
/// 2- and 1-byte loads of the `u32 *` of `bpf_fentry_test9`. `__success
/// __retval(0)` for the 8-byte loads, `__failure` with `__msg("size 4 must
/// be 8")`, `__msg("size 2 must be 8")` and `__msg("size 1 must be 8")` for
/// the narrow ones: the kernel loads seven programs and ends the load of
/// three at the load.
const _: () = {
    #[inline(never)]
    fn fentry_ppvoid_as_scalar(context: &[u8; 8]) -> u64 {
        let _r2 = load64(context.as_ptr(), 0);
        0
    }

    #[inline(never)]
    fn fentry_pppvoid_as_scalar(context: &[u8; 8]) -> u64 {
        let _r2 = load64(context.as_ptr(), 0);
        0
    }

    #[inline(never)]
    fn fentry_ppfile_as_scalar(context: &[u8; 8]) -> u64 {
        let _r2 = load64(context.as_ptr(), 0);
        0
    }

    #[inline(never)]
    fn fexit_ppfile_as_scalar(context: &[u8; 8]) -> u64 {
        let _r2 = load64(context.as_ptr(), 0);
        0
    }

    #[inline(never)]
    fn btf_ctx_access_accept(context: &[u8; 16]) -> u64 {
        let _r2 = load64(context.as_ptr(), 8);
        0
    }

    #[inline(never)]
    fn ctx_access_u32_pointer_accept(context: &[u8; 8]) -> u64 {
        let _r2 = load64(context.as_ptr(), 0);
        0
    }

    #[inline(never)]
    fn ctx_access_u32_pointer_reject_32() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ctx_access_u32_pointer_reject_16() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ctx_access_u32_pointer_reject_8() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ctx_access_const_void_pointer_accept(context: &[u8; 8]) -> u64 {
        let _r2 = load64(context.as_ptr(), 0);
        0
    }

    holds!(
        fentry_ppvoid_as_scalar,
        fentry_pppvoid_as_scalar,
        fentry_ppfile_as_scalar,
        fexit_ppfile_as_scalar,
        btf_ctx_access_accept,
        ctx_access_u32_pointer_accept,
        ctx_access_const_void_pointer_accept,
        => [LinuxSafe, XDP]
    );
    breaks!(
        ctx_access_u32_pointer_reject_32,
        ctx_access_u32_pointer_reject_16,
        ctx_access_u32_pointer_reject_8,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_flow_keys.c:8` to `:93`, the `flow_keys` pointer of a
/// `flow_dissector` program, `struct bpf_flow_keys` of 56 bytes: an 8-byte
/// load past `r1 += 8`, an 8-byte load and an 8-byte store past `r1 +=
/// 4096`, an 8-byte load at the offset 4096, and an 8-byte load past `r1 +=
/// bpf_get_prandom_u32() & 0xFFFF`. `__success`, `__failure
/// __msg("invalid access to flow keys off=4096 size=8")` (three times) and
/// `__failure __msg("R1 pointer arithmetic on flow_keys prohibited")`: the
/// kernel loads the first program and ends the load of the other four.
const _: () = {
    #[inline(never)]
    fn flow_keys_const_inbounds(flow_keys: &mut [u8; 56]) -> u64 {
        let mut r1 = flow_keys.as_mut_ptr();
        r1 = r1.wrapping_add(8);
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn flow_keys_const_oob_read(flow_keys: &mut [u8; 56]) -> u64 {
        let mut r1 = flow_keys.as_mut_ptr();
        r1 = r1.wrapping_add(4096);
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn flow_keys_const_oob_write(flow_keys: &mut [u8; 56]) -> u64 {
        let mut r1 = flow_keys.as_mut_ptr();
        r1 = r1.wrapping_add(4096);
        let r2: u64 = 0;
        store64(r1, 0, r2);
        0
    }

    #[inline(never)]
    fn flow_keys_insn_off_oob(flow_keys: &mut [u8; 56]) -> u64 {
        let r1 = flow_keys.as_mut_ptr();
        let _r0 = load64(r1, 4096);
        0
    }

    #[inline(never)]
    fn flow_keys_var_read(flow_keys: &mut [u8; 56], random: u32) -> u64 {
        let mut r0 = u64::from(random);
        r0 &= 0xFFFF;
        let mut r1 = flow_keys.as_mut_ptr();
        r1 = r1.wrapping_add(offset(r0));
        let _r0 = load64(r1, 0);
        0
    }

    holds!(flow_keys_const_inbounds => [LinuxSafe, XDP]);
    breaks!(
        flow_keys_const_oob_read,
        flow_keys_const_oob_write,
        flow_keys_insn_off_oob,
        flow_keys_var_read,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_netfilter_ctx.c:11` to `:66`, "netfilter invalid context
/// access, size too short" (twice), "past end of ctx" and "netfilter
/// invalid context, write": a 1-byte load of `state` (0), a 2-byte load of
/// `skb` (8), an 8-byte load at `sizeof(struct bpf_nf_ctx)` (16), and an
/// 8-byte store of the context pointer at 0 through its copy `r2`.
/// `__failure __msg("invalid bpf_context access")`: the kernel ends each
/// load at the access.
const _: () = {
    #[inline(never)]
    fn with_invalid_ctx_access_test1() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn with_invalid_ctx_access_test2() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn with_invalid_ctx_access_test3() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn with_invalid_ctx_access_test4() -> u64 {
        ended();
        1
    }

    breaks!(
        with_invalid_ctx_access_test1,
        with_invalid_ctx_access_test2,
        with_invalid_ctx_access_test3,
        with_invalid_ctx_access_test4,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_netfilter_ctx.c:71` to `:132`, the writes into the
/// kernel objects of a `netfilter` context ("netfilter valid context read
/// and invalid write", "netfilter test prog with skb write access", "...
/// with skb data write access"): `state->sk = NULL` on the `struct
/// nf_hook_state` of `ctx->state`, `ctx->skb->len = 1` on the `struct
/// sk_buff` of `ctx->skb`, and `ctx->skb->data[0] = 0` through the packet
/// pointer the kernel answers as untrusted read-only memory. `__failure`
/// with `__msg("only read is supported")` (twice) and `__msg("cannot write
/// into rdonly_untrusted_mem")`: the kernel ends each load.
const _: () = {
    #[inline(never)]
    fn with_invalid_ctx_access_test5(state_sk: &u64) -> u64 {
        // SAFETY: the store writes the 8 bytes of `state->sk`.
        unsafe { ptr::from_ref(state_sk).cast_mut().write(0) };
        1
    }

    #[inline(never)]
    fn skb_len_write(skb_len: &u32) -> u64 {
        // SAFETY: the store writes the 4 bytes of `ctx->skb->len`.
        unsafe { ptr::from_ref(skb_len).cast_mut().write(1) };
        1
    }

    #[inline(never)]
    fn skb_data_write(skb_data: *const u8) -> u64 {
        store8(skb_data.cast_mut(), 0, 0);
        1
    }

    breaks!(
        with_invalid_ctx_access_test5,
        skb_len_write,
        skb_data_write,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_netfilter_ctx.c:82` to `:192`, the packet of a
/// `netfilter` context read through a dynptr ("netfilter test prog with
/// skb and state read access", "... with bpf_dynptr_write", "... with
/// bpf_dynptr_slice_rdwr", "... with bpf_dynptr_slice + write"): past
/// `ctx->skb->len > 20`, `bpf_dynptr_from_skb` over `ctx->skb`, a 20-byte
/// slice of the IP header, `state->pf == 2` and a 40-byte slice of the TCP
/// header at `iph->ihl << 2` answer whether `th->dest` holds
/// `bpf_htons(22)`; `bpf_dynptr_write` of 1 byte answers its error for the
/// read-only packet; `bpf_dynptr_slice_rdwr` asks for 20 writable bytes;
/// and a store of 42 into `iph->protocol` (9) of the read-only slice.
/// `__success __failure_unpriv __retval(0)` (twice), `__failure __msg("the
/// prog does not allow writes to packet data")` and `__failure
/// __msg("cannot write into rdonly_mem")`: the kernel ends the load of the
/// first two for the unprivileged loader and the load of the last two for
/// both.
const _: () = {
    #[inline(never)]
    fn with_valid_ctx_access_test6(
        skb: *const u8,
        skb_len: &u32,
        state_pf: &u8,
    ) -> u64 {
        let mut buffer_iph = [0_u8; 20];
        let mut buffer_th = [0_u8; 40];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let ptr = ptr.as_mut_ptr().cast::<u8>();
        if *skb_len <= 20 || bpf_dynptr_from_skb(skb, 0, ptr) != 0 {
            return 1;
        }
        let iph = bpf_dynptr_slice(ptr, 0, buffer_iph.as_mut_ptr(), 20);
        if iph.is_null() {
            return 1;
        }
        if *state_pf != 2 {
            return 1;
        }
        let ihl = (low8(load8(iph, 0)) & 0xf) << 2;
        let th =
            bpf_dynptr_slice(ptr, u64::from(ihl), buffer_th.as_mut_ptr(), 40);
        if th.is_null() {
            return 1;
        }
        if load16(th, 2) == u64::from(22_u16.swap_bytes()) {
            1
        } else {
            0
        }
    }

    #[inline(never)]
    fn with_dynptr_write(skb: *const u8) -> u64 {
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let ptr = ptr.as_mut_ptr().cast::<u8>();
        let buffer = [0_u8; 1];
        if bpf_dynptr_from_skb(skb, 0, ptr) != 0 {
            return 1;
        }
        if bpf_dynptr_write(ptr, 0, buffer.as_ptr(), 1, 0) != 0 {
            return 0;
        }
        1
    }

    #[inline(never)]
    fn with_dynptr_rdwr(skb: *const u8) -> u64 {
        let mut buffer_iph = [0_u8; 20];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let ptr = ptr.as_mut_ptr().cast::<u8>();
        if bpf_dynptr_from_skb(skb, 0, ptr) != 0 {
            return 1;
        }
        let iph = bpf_dynptr_slice_rdwr(ptr, 0, buffer_iph.as_mut_ptr(), 20);
        if iph.is_null() {
            return 0;
        }
        1
    }

    #[inline(never)]
    fn with_dynptr_store(skb: *const u8) -> u64 {
        let mut buffer_iph = [0_u8; 20];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let ptr = ptr.as_mut_ptr().cast::<u8>();
        if bpf_dynptr_from_skb(skb, 0, ptr) != 0 {
            return 1;
        }
        let iph = bpf_dynptr_slice(ptr, 0, buffer_iph.as_mut_ptr(), 20);
        if iph.is_null() {
            return 0;
        }
        store8(iph.cast_mut(), 9, 42);
        1
    }

    breaks!(
        with_valid_ctx_access_test6,
        with_dynptr_write,
        with_dynptr_rdwr,
        with_dynptr_store,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_sock_addr.c:9` to `:329`, the return values of the
/// `cgroup/sock_addr` hooks: `recvmsg4`, `recvmsg6`, `recvmsg_unix`,
/// `getpeername4`, `getpeername6`, `getpeername_unix`, `getsockname4`,
/// `getsockname6` and `getsockname_unix` return 1 alone; `sendmsg4`,
/// `sendmsg6`, `sendmsg_unix`, `connect4`, `connect6` and `connect_unix`
/// return 0 or 1; `bind4` and `bind6` return 0 to 3. Each row spells one
/// program: its line, its name, the value it returns and its verdict; an
/// exit outside the range reads as [`ended`]. `__success` for the values
/// inside, `__failure __msg("At program exit the register R0 has smin=0
/// smax=0 should have been in [1, 1]")`, `__msg("... smin=2 smax=2 ...
/// [0, 1]")` and `__msg("... smin=4 smax=4 ... [0, 3]")` for the values
/// outside: the kernel loads twenty-nine programs and ends the load of
/// seventeen.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro return_code($(
        $line:literal $name:ident => $r0:expr, $verdict:ident;
    )+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                $r0
            }

            $verdict!($name => [LinuxSafe, XDP]);
        )+
    }

    return_code! {
        11 recvmsg4_good_return_code => 1, holds;
        18 recvmsg4_bad_return_code => ended(), breaks;
        25 recvmsg6_good_return_code => 1, holds;
        32 recvmsg6_bad_return_code => ended(), breaks;
        39 recvmsg_unix_good_return_code => 1, holds;
        46 recvmsg_unix_bad_return_code => ended(), breaks;
        53 sendmsg4_good_return_code_0 => 0, holds;
        60 sendmsg4_good_return_code_1 => 1, holds;
        67 sendmsg4_bad_return_code => ended(), breaks;
        74 sendmsg6_good_return_code_0 => 0, holds;
        81 sendmsg6_good_return_code_1 => 1, holds;
        88 sendmsg6_bad_return_code => ended(), breaks;
        95 sendmsg_unix_good_return_code_0 => 0, holds;
        102 sendmsg_unix_good_return_code_1 => 1, holds;
        109 sendmsg_unix_bad_return_code => ended(), breaks;
        116 getpeername4_good_return_code => 1, holds;
        123 getpeername4_bad_return_code => ended(), breaks;
        130 getpeername6_good_return_code => 1, holds;
        137 getpeername6_bad_return_code => ended(), breaks;
        144 getpeername_unix_good_return_code => 1, holds;
        151 getpeername_unix_bad_return_code => ended(), breaks;
        158 getsockname4_good_return_code => 1, holds;
        165 getsockname4_bad_return_code => ended(), breaks;
        172 getsockname6_good_return_code => 1, holds;
        179 getsockname6_bad_return_code => ended(), breaks;
        186 getsockname_unix_good_return_code => 1, holds;
        193 getsockname_unix_unix_bad_return_code => ended(), breaks;
        200 bind4_good_return_code_0 => 0, holds;
        207 bind4_good_return_code_1 => 1, holds;
        214 bind4_good_return_code_2 => 2, holds;
        221 bind4_good_return_code_3 => 3, holds;
        228 bind4_bad_return_code => ended(), breaks;
        235 bind6_good_return_code_0 => 0, holds;
        242 bind6_good_return_code_1 => 1, holds;
        249 bind6_good_return_code_2 => 2, holds;
        256 bind6_good_return_code_3 => 3, holds;
        263 bind6_bad_return_code => ended(), breaks;
        270 connect4_good_return_code_0 => 0, holds;
        277 connect4_good_return_code_1 => 1, holds;
        284 connect4_bad_return_code => ended(), breaks;
        291 connect6_good_return_code_0 => 0, holds;
        298 connect6_good_return_code_1 => 1, holds;
        305 connect6_bad_return_code => ended(), breaks;
        312 connect_unix_good_return_code_0 => 0, holds;
        319 connect_unix_good_return_code_1 => 1, holds;
        326 connect_unix_bad_return_code => ended(), breaks;
    }
};

/// `progs/verifier_cgroup_skb.c:8` to `:133`, "direct packet read test#1"
/// to "test#4 for CGROUP_SKB": the loads of `data` (76) and `data_end` (80)
/// and a 1-byte packet load past `data + 8 <= data_end`, with the loads of
/// `len`, `pkt_type`, `queue_mapping`, `protocol` and `vlan_present` and a
/// load and store of `mark`; the loads of `vlan_tci`, `vlan_proto`,
/// `ingress_ifindex`, `tc_index` and `hash` and a load and store of
/// `priority`; the loads and stores of `cb[0]` to `cb[4]` and the load of
/// `napi_id`; and the loads of `family` to `local_port` (88 to 136).
/// `__success __failure_unpriv __msg_unpriv("invalid bpf_context access
/// off=76 size=4") __retval(0)` and `__success __success_unpriv
/// __retval(0)` (three times): the kernel ends the load of the first
/// program for the unprivileged loader at `data` and loads the other three
/// for both loaders.
const _: () = {
    #[inline(never)]
    fn test_1_for_cgroup_skb(context: &mut [u8; 192], packet: &[u8]) -> u64 {
        let r1 = context.as_mut_ptr();
        let _r2 = ended();
        let r3 = packet.len();
        let _r4 = load32(r1, 0);
        let _r5 = load32(r1, 4);
        let r6 = load32(r1, 8);
        store32(r1, 8, r6);
        let _r7 = load32(r1, 12);
        let _r8 = load32(r1, 16);
        let _r9 = load32(r1, 20);
        if 8 <= r3 {
            let _r0 = load8(packet.as_ptr(), 0);
        }
        0
    }

    #[inline(never)]
    fn test_2_for_cgroup_skb(context: &mut [u8; 192]) -> u64 {
        let r1 = context.as_mut_ptr();
        let _r4 = load32(r1, 24);
        let _r5 = load32(r1, 28);
        let r6 = load32(r1, 32);
        store32(r1, 32, r6);
        let _r7 = load32(r1, 36);
        let _r8 = load32(r1, 44);
        let _r9 = load32(r1, 68);
        0
    }

    #[inline(never)]
    fn test_3_for_cgroup_skb(context: &mut [u8; 192]) -> u64 {
        let r1 = context.as_mut_ptr();
        let r4 = load32(r1, 48);
        let r5 = load32(r1, 52);
        let r6 = load32(r1, 56);
        let r7 = load32(r1, 60);
        let r8 = load32(r1, 64);
        let _r9 = load32(r1, 84);
        store32(r1, 48, r4);
        store32(r1, 52, r5);
        store32(r1, 56, r6);
        store32(r1, 60, r7);
        store32(r1, 64, r8);
        0
    }

    #[inline(never)]
    fn test_4_for_cgroup_skb(context: &[u8; 192]) -> u64 {
        let r1 = context.as_ptr();
        let _r2 = load32(r1, 88);
        let _r3 = load32(r1, 92);
        let _r4 = load32(r1, 96);
        let _r5 = load32(r1, 100);
        let _r5 = load32(r1, 104);
        let _r5 = load32(r1, 108);
        let _r5 = load32(r1, 112);
        let _r6 = load32(r1, 116);
        let _r6 = load32(r1, 120);
        let _r6 = load32(r1, 124);
        let _r6 = load32(r1, 128);
        let _r7 = load32(r1, 132);
        let _r8 = load32(r1, 136);
        0
    }

    holds!(
        test_2_for_cgroup_skb,
        test_3_for_cgroup_skb,
        test_4_for_cgroup_skb,
        => [LinuxSafe, XDP]
    );
    breaks!(test_1_for_cgroup_skb => [LinuxSafe, XDP]);
};

/// `progs/verifier_cgroup_skb.c:135` to `:225`, "invalid access of
/// tc_classid for CGROUP_SKB", "invalid access of data_meta ...", "invalid
/// access of flow_keys ...", "invalid write access to napi_id ...", "write
/// tstamp from CGROUP_SKB" and "read tstamp from CGROUP_SKB": 4-byte loads
/// of `tc_classid` (72), `data_meta` (140) and `flow_keys` (144), a load
/// and a store of `napi_id` (84), an 8-byte store and an 8-byte load of
/// `tstamp` (152). `__failure __msg("invalid bpf_context access")
/// __failure_unpriv` (four times), `__success __failure_unpriv
/// __msg_unpriv("invalid bpf_context access off=152 size=8") __retval(0)`
/// and `__success __success_unpriv __retval(0)`: the kernel ends the load
/// of the first five, the store of `tstamp` for the unprivileged loader,
/// and loads the last for both loaders.
const _: () = {
    #[inline(never)]
    fn tc_classid_for_cgroup_skb() -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn data_meta_for_cgroup_skb() -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn flow_keys_for_cgroup_skb() -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn napi_id_for_cgroup_skb(context: &[u8; 192]) -> u64 {
        let _r9 = load32(context.as_ptr(), 84);
        ended();
        0
    }

    #[inline(never)]
    fn write_tstamp_from_cgroup_skb() -> u64 {
        let _r0: u64 = 0;
        ended();
        0
    }

    #[inline(never)]
    fn read_tstamp_from_cgroup_skb(context: &[u8; 192]) -> u64 {
        let _r0 = load64(context.as_ptr(), 152);
        0
    }

    holds!(read_tstamp_from_cgroup_skb => [LinuxSafe, XDP]);
    breaks!(
        tc_classid_for_cgroup_skb,
        data_meta_for_cgroup_skb,
        flow_keys_for_cgroup_skb,
        napi_id_for_cgroup_skb,
        write_tstamp_from_cgroup_skb,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_lwt.c:8` to `:149`, the direct packet accesses of the
/// light-weight tunnel programs ("invalid direct packet write for LWT_IN",
/// "... LWT_OUT", "direct packet write for LWT_XMIT", "direct packet read
/// for LWT_IN", "... LWT_OUT", "... LWT_XMIT", "overlapping checks for
/// direct packet access"): past `data + 8 <= data_end`, a store of the low
/// byte of `data` at the first byte, a load of it, and past `data + 6 <=
/// data_end` as well a 2-byte load at 6. `lwt_in` and `lwt_out` keep their
/// packet read-only. `__failure __msg("cannot write into packet")` for the
/// two writes of `lwt_in` and `lwt_out`, `__success __retval(0)` for the
/// other five: the kernel ends the load of the two and loads the five.
const _: () = {
    #[inline(never)]
    fn packet_write_for_lwt_in(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            store8(r2.cast_mut(), 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn packet_write_for_lwt_out(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            store8(r2.cast_mut(), 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn packet_write_for_lwt_xmit(packet: &mut [u8]) -> u64 {
        let r2 = packet.as_mut_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            store8(r2, 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn packet_read_for_lwt_in(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn packet_read_for_lwt_out(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn packet_read_for_lwt_xmit(packet: &mut [u8]) -> u64 {
        let r2 = packet.as_mut_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn checks_for_direct_packet_access(packet: &mut [u8]) -> u64 {
        let r2 = packet.as_mut_ptr();
        let r3 = packet.len();
        if 8 <= r3 && 6 <= r3 {
            let _r0 = load16(r2, 6);
        }
        0
    }

    holds!(
        packet_write_for_lwt_xmit,
        packet_read_for_lwt_in,
        packet_read_for_lwt_out,
        packet_read_for_lwt_xmit,
        checks_for_direct_packet_access,
        => [LinuxSafe, XDP]
    );
    breaks!(
        packet_write_for_lwt_in,
        packet_write_for_lwt_out,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_lwt.c:151` to `:232`, "make headroom for LWT_XMIT",
/// "invalid access of tc_classid for LWT_IN", "... LWT_OUT", "...
/// LWT_XMIT" and "check skb->tc_classid half load not permitted for lwt
/// prog": `bpf_skb_change_head` of 34 and of 42 bytes on the context kept
/// in `r6`; a 4-byte load of `tc_classid` (72) in a `socket` program, three
/// times; and a 2-byte load of `tc_classid` in an `lwt_in` program.
/// `__success __retval(0)`, `__failure __msg("invalid bpf_context access")
/// __failure_unpriv` (three times) and `__failure __msg("invalid
/// bpf_context access")`: the kernel loads the first program and ends the
/// load of the other four at the load.
const _: () = {
    #[inline(never)]
    fn make_headroom_for_lwt_xmit(context: *const u8) -> u64 {
        let r6 = context;
        let r2: u64 = 34;
        let r3: u64 = 0;
        bpf_skb_change_head(context, low32(r2), r3);
        let r1 = r6;
        let r2: u64 = 42;
        let r3: u64 = 0;
        bpf_skb_change_head(r1, low32(r2), r3);
        0
    }

    #[inline(never)]
    fn tc_classid_for_lwt_in() -> u64 {
        ended()
    }

    #[inline(never)]
    fn tc_classid_for_lwt_out() -> u64 {
        ended()
    }

    #[inline(never)]
    fn tc_classid_for_lwt_xmit() -> u64 {
        ended()
    }

    #[inline(never)]
    fn not_permitted_for_lwt_prog() -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    holds!(make_headroom_for_lwt_xmit => [LinuxSafe, XDP]);
    breaks!(
        tc_classid_for_lwt_in,
        tc_classid_for_lwt_out,
        tc_classid_for_lwt_xmit,
        not_permitted_for_lwt_prog,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_raw_tp_writable.c:249` and `:284`,
/// `tracepoint_writable_reject_variable_offset` ("raw_tracepoint_writable:
/// reject variable offset") and
/// `tracepoint_writable_reject_negative_const_offset` ("... reject negative
/// const offset"): the writable buffer of the tracepoint (`r6`, the first
/// argument) moves by the 4-byte value of `map_hash_8b` at key 0 before an
/// 8-byte store of 4242, and by -8 before an 8-byte load. `__failure
/// __msg("R6 invalid variable buffer offset: off=0, var_off=(0x0;
/// 0xffffffff)") __flag(BPF_F_ANY_ALIGNMENT)` and `__failure
/// __msg("invalid negative tracepoint buffer offset")`: the kernel ends
/// both loads.
const _: () = {
    #[inline(never)]
    fn tracepoint_writable_reject_variable_offset(
        tp_buffer: &mut [u8; 8],
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let mut r6 = tp_buffer.as_mut_ptr();
        let _key = u64::from(0_u32);
        let Some(value) = value else {
            return 0;
        };
        let r0 = load32(value.as_ptr(), 0);
        r6 = r6.wrapping_add(offset(r0));
        let r7: u64 = 4242;
        store64(r6, 0, r7);
        0
    }

    #[inline(never)]
    fn tracepoint_writable_reject_negative_const_offset(
        tp_buffer: &mut [u8; 8],
    ) -> u64 {
        let mut r6 = tp_buffer.as_mut_ptr();
        r6 = r6.wrapping_sub(8);
        load64(r6, 0)
    }

    breaks!(
        tracepoint_writable_reject_variable_offset,
        tracepoint_writable_reject_negative_const_offset,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bitfield_write.c:24` to `:98`, the CO-RE bitfield round
/// trips of a `tc` program on a frame copy of `struct
/// core_reloc_bitfields` (16 bytes): `BPF_CORE_WRITE_BITFIELD` loads the
/// container of the field, clears the field bits and ors in the new value,
/// and `BPF_CORE_READ_BITFIELD` shifts the field out of its container,
/// arithmetically for a signed field. `ub1` holds bit 0 and `ub2` bits 1
/// and 2 of the byte at 0, `ub7` bits 3 to 9 of the word at 0, and `sb4`
/// bits 2 to 5 of the byte at 1. The programs write `ub2 = 3`; `ub2 = 1`
/// and `sb4 = -1`; `ub1 = 1` and `ub2 = 3`; `ub1 = 1` and `ub7 = 16`, and
/// return the fields read back. `__success` with `__retval(3)`,
/// `__retval(0x3FD)`, `__retval(7)` and `__retval(0x21)`: the kernel loads
/// each program.
const _: () = {
    #[inline(never)]
    fn single_field_roundtrip() -> u64 {
        let mut bitfields = [0_u8; 16];
        let p = bitfields.as_mut_ptr();
        let val = load8(p, 0);
        store8(p, 0, (val & !0b110) | ((3 << 1) & 0b110));
        (load8(p, 0) >> 1) & 0b11
    }

    #[inline(never)]
    fn multiple_field_roundtrip() -> u64 {
        let mut bitfields = [0_u8; 16];
        let p = bitfields.as_mut_ptr();
        let val = load8(p, 0);
        store8(p, 0, (val & !0b110) | ((1 << 1) & 0b110));
        let val = load8(p, 1);
        let nval = (-1_i64).cast_unsigned();
        store8(p, 1, (val & !0b11_1100) | ((nval << 2) & 0b11_1100));
        let ub2 = (load8(p, 0) >> 1) & 0b11;
        let sb4 = ((load8(p, 1) << 58).cast_signed() >> 60).cast_unsigned();
        (u64::from(low8(sb4)) << 2) | ub2
    }

    #[inline(never)]
    fn adjacent_field_roundtrip() -> u64 {
        let mut bitfields = [0_u8; 16];
        let p = bitfields.as_mut_ptr();
        let val = load8(p, 0);
        store8(p, 0, (val & !0b1) | (1 & 0b1));
        let val = load8(p, 0);
        store8(p, 0, (val & !0b110) | ((3 << 1) & 0b110));
        let ub1 = load8(p, 0) & 0b1;
        let ub2 = (load8(p, 0) >> 1) & 0b11;
        (ub2 << 1) | ub1
    }

    #[inline(never)]
    fn multibyte_field_roundtrip() -> u64 {
        let mut bitfields = [0_u8; 16];
        let p = bitfields.as_mut_ptr();
        let val = load8(p, 0);
        store8(p, 0, (val & !0b1) | (1 & 0b1));
        let val = load32(p, 0);
        store32(p, 0, (val & !0b11_1111_1000) | ((16 << 3) & 0b11_1111_1000));
        let ub1 = load8(p, 0) & 0b1;
        let ub7 = (load32(p, 0) >> 3) & 0x7f;
        (ub7 << 1) | ub1
    }

    holds!(
        single_field_roundtrip,
        multiple_field_roundtrip,
        adjacent_field_roundtrip,
        multibyte_field_roundtrip,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_leak_ptr.c:115` to `:190`, "leak pointer into ctx 1" to
/// "3" and "leak pointer into map val": an 8-byte store of 0 into `cb[0]`
/// (48) of the `socket` context, then an atomic add of the map pointer and
/// of the frame pointer into it; an 8-byte store of the map pointer into
/// `cb[0]`; and an 8-byte store of 0 into the value of `map_hash_8b` past
/// its null check, then an atomic add of the context pointer into it.
/// `__failure __msg("BPF_ATOMIC stores into R1 ctx is not allowed")
/// __failure_unpriv` (twice), `__success __failure_unpriv
/// __msg_unpriv("R2 leaks addr into ctx") __retval(0)` and `__success
/// __failure_unpriv __msg_unpriv("R6 leaks addr into mem") __retval(0)`:
/// the kernel ends the load of the first two for both loaders and of the
/// last two for the unprivileged loader.
const _: () = {
    #[inline(never)]
    fn leak_pointer_into_ctx_1(
        context: &mut [u8; 192],
        map_hash_8b: *const u8,
    ) -> u64 {
        let r1 = context.as_mut_ptr();
        let r0: u64 = 0;
        store64(r1, 48, r0);
        let r2 = map_hash_8b;
        // SAFETY: the atomic adds the map pointer to the 8 bytes of
        // `cb[0]`.
        unsafe { AtomicU64::from_ptr(r1.wrapping_add(48).cast()) }
            .fetch_add(address(r2), Relaxed);
        r0
    }

    #[inline(never)]
    fn leak_pointer_into_ctx_2(context: &mut [u8; 192]) -> u64 {
        let frame: [u8; 0] = [];
        let r10 = frame.as_ptr();
        let r1 = context.as_mut_ptr();
        let r0: u64 = 0;
        store64(r1, 48, r0);
        // SAFETY: the atomic adds the frame pointer to the 8 bytes of
        // `cb[0]`.
        unsafe { AtomicU64::from_ptr(r1.wrapping_add(48).cast()) }
            .fetch_add(address(r10), Relaxed);
        r0
    }

    #[inline(never)]
    fn leak_pointer_into_ctx_3(
        context: &mut [u8; 192],
        map_hash_8b: *const u8,
    ) -> u64 {
        let r1 = context.as_mut_ptr();
        let r0: u64 = 0;
        let r2 = map_hash_8b;
        store64(r1, 48, address(r2));
        r0
    }

    #[inline(never)]
    fn leak_pointer_into_map_val(
        context: *const u8,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = context;
        let _key: u64 = 0;
        if let Some(value) = value {
            let r0 = value.as_mut_ptr();
            let r3: u64 = 0;
            store64(r0, 0, r3);
            // SAFETY: the atomic adds the context pointer to the 8 bytes of
            // the value.
            unsafe { AtomicU64::from_ptr(r0.cast()) }
                .fetch_add(address(r6), Relaxed);
        }
        0
    }

    breaks!(
        leak_pointer_into_ctx_1,
        leak_pointer_into_ctx_2,
        leak_pointer_into_ctx_3,
        leak_pointer_into_map_val,
        => [LinuxSafe, XDP]
    );
};

/// `progs/lwt_misc.c:199`, `test_missing_dst`: a frame `struct iphdr` of
/// 20 zero bytes with `ihl = 5` and `version = 4` goes to
/// `bpf_lwt_push_encap` as the `BPF_LWT_ENCAP_IP` (2) header of the
/// `lwt_xmit` context. `__success __retval(0)`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn test_missing_dst(skb: *const u8) -> u64 {
        let mut iph = [0_u8; 20];
        iph[0] = (iph[0] & !0x0f) | 5;
        iph[0] = (iph[0] & !0xf0) | (4 << 4);
        bpf_lwt_push_encap(skb, 2, iph.as_ptr(), 20);
        0
    }

    holds!(test_missing_dst => [LinuxSafe, XDP]);
};

/// `progs/verifier_ldsx.c:154` to `:265`, `ldsx_ctx_1` to `ldsx_ctx_8`
/// ("LDSX, xdp s32 xdp_md->data" to "LDSX, flow_dissector s32
/// __sk_buff->data_end"): a sign-extending 4-byte load of `data` (0),
/// `data_end` (4) and `data_meta` (8) of `struct xdp_md`, of `data` (76),
/// `data_end` (80) and `data_meta` (140) of the `tcx/ingress` context, and
/// of `data` and `data_end` of the `flow_dissector` context. `__failure
/// __msg("invalid bpf_context access")`: the kernel ends each load at the
/// load.
const _: () = {
    #[inline(never)]
    fn ldsx_ctx_1() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_2() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_3() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_4() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_5() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_6() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_7() -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_8() -> u64 {
        let _r2 = ended();
        0
    }

    breaks!(
        ldsx_ctx_1, ldsx_ctx_2, ldsx_ctx_3, ldsx_ctx_4, ldsx_ctx_5, ldsx_ctx_6,
        ldsx_ctx_7, ldsx_ctx_8,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:2`, "access skb fields ok": 4-byte loads of `len`
/// (0), `pkt_type` (4), `protocol` (16), `vlan_present` (20), `vlan_tci`
/// (24) and `napi_id` (84), each followed by `if r0 >= 0`, which jumps over
/// the loads of `mark` (8) and `queue_mapping` (12) and lands on the next
/// instruction for the others. `.result = ACCEPT`: the kernel loads the
/// `socket` program for both loaders.
const _: () = {
    #[inline(never)]
    #[allow(unused_comparisons)]
    #[allow(unused_assignments)]
    fn access_skb_fields_ok(context: &[u8; 192]) -> u64 {
        let r1 = context.as_ptr();
        let mut r0 = load32(r1, 0);
        'l0: {
            if r0 >= 0 {
                break 'l0;
            }
            r0 = load32(r1, 8);
        }
        r0 = load32(r1, 4);
        'l1: {
            if r0 >= 0 {
                break 'l1;
            }
            r0 = load32(r1, 12);
        }
        r0 = load32(r1, 16);
        'l2: {
            if r0 >= 0 {
                break 'l2;
            }
        }
        r0 = load32(r1, 20);
        'l3: {
            if r0 >= 0 {
                break 'l3;
            }
        }
        r0 = load32(r1, 24);
        'l4: {
            if r0 >= 0 {
                break 'l4;
            }
        }
        r0 = load32(r1, 84);
        'l5: {
            if r0 >= 0 {
                break 'l5;
            }
        }
        r0
    }

    holds!(access_skb_fields_ok => [LinuxSafe, XDP]);
};

/// `verifier/ctx_skb.c:33` to `:106`, "access skb fields bad1" to "bad4": a
/// 4-byte load at -4 of the context; and `if r1 >= 0` on the context
/// pointer, whose other side looks up `map_hash_8b` and moves the value
/// pointer into `r1`, so the one load of `pkt_type` (4), or of `len` (0)
/// into `r1`, reads the context on one path and the map value on the other
/// (bad2 falls into the load, bad3 and bad4 jump back onto it). `.errstr =
/// "invalid bpf_context access"` and `.errstr = "different pointers"`,
/// `.errstr_unpriv = "R1 pointer comparison"` (three times), `.result =
/// REJECT`: the kernel ends each load for both loaders.
const _: () = {
    #[inline(never)]
    fn access_skb_fields_bad1() -> u64 {
        ended()
    }

    #[inline(never)]
    #[allow(unused_comparisons)]
    fn access_skb_fields_bad2(
        context: &[u8; 192],
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let mut r1 = context.as_ptr();
        'insn10: {
            if address(r1) >= 0 {
                break 'insn10;
            }
            let _key: u64 = 0;
            let Some(value) = value else {
                return 0;
            };
            r1 = value.as_ptr();
        }
        load32(r1, 4)
    }

    #[inline(never)]
    #[allow(unused_comparisons)]
    fn access_skb_fields_bad3(
        context: &[u8; 192],
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let r1 = context.as_ptr();
        if address(r1) >= 0 {
            let _key: u64 = 0;
            let Some(value) = value else {
                return 0;
            };
            let r1 = value.as_ptr();
            return load32(r1, 4);
        }
        load32(r1, 4)
    }

    #[inline(never)]
    #[allow(unused_comparisons)]
    fn access_skb_fields_bad4(
        context: &[u8; 192],
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let r1 = context.as_ptr();
        if address(r1) >= 0 {
            let _key: u64 = 0;
            let Some(value) = value else {
                return 0;
            };
            let r1 = value.as_ptr();
            let _r1 = load32(r1, 0);
            return 0;
        }
        let _r1 = load32(r1, 0);
        0
    }

    breaks!(
        access_skb_fields_bad1,
        access_skb_fields_bad2,
        access_skb_fields_bad3,
        access_skb_fields_bad4,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:108` to `:166`, "invalid access __sk_buff family",
/// "... remote_ip4", "... local_ip4", "... remote_ip6", "... local_ip6" and
/// the first "... remote_port": a 4-byte load of `family` (88),
/// `remote_ip4` (92), `local_ip4` (96), `remote_ip6` (100), `local_ip6`
/// (116) and `remote_port` (132), fields the `socket` program type
/// hides. `.errstr = "invalid bpf_context access"`, `.result = REJECT`: the
/// kernel ends each load at the load.
const _: () = {
    #[inline(never)]
    fn invalid_access_sk_buff_family() -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_access_sk_buff_remote_ip4() -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_access_sk_buff_local_ip4() -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_access_sk_buff_remote_ip6() -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_access_sk_buff_local_ip6() -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_access_sk_buff_remote_port() -> u64 {
        ended()
    }

    breaks!(
        invalid_access_sk_buff_family,
        invalid_access_sk_buff_remote_ip4,
        invalid_access_sk_buff_local_ip4,
        invalid_access_sk_buff_remote_ip6,
        invalid_access_sk_buff_local_ip6,
        invalid_access_sk_buff_remote_port,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:168`, the second "invalid access __sk_buff
/// remote_port": a 4-byte load of `local_port` (136) in a `socket`
/// program. `.errstr = "invalid bpf_context access"`, `.result = REJECT`:
/// the kernel ends the load at the load.
const _: () = {
    #[inline(never)]
    fn invalid_access_sk_buff_remote_port() -> u64 {
        ended()
    }

    breaks!(invalid_access_sk_buff_remote_port => [LinuxSafe, XDP]);
};

/// `verifier/ctx_skb.c:178` to `:248`, "valid access __sk_buff family",
/// "... remote_ip4", "... local_ip4", "... remote_ip6", "... local_ip6" and
/// the first "... remote_port" of an `sk_skb` program: 4-byte loads of
/// `family` (88), `remote_ip4` (92), `local_ip4` (96), the four words of
/// `remote_ip6` (100 to 112) and of `local_ip6` (116 to 128), and
/// `remote_port` (132), each program returning its last load. `.result =
/// ACCEPT`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn valid_access_sk_buff_family(context: &[u8; 192]) -> u64 {
        load32(context.as_ptr(), 88)
    }

    #[inline(never)]
    fn valid_access_sk_buff_remote_ip4(context: &[u8; 192]) -> u64 {
        load32(context.as_ptr(), 92)
    }

    #[inline(never)]
    fn valid_access_sk_buff_local_ip4(context: &[u8; 192]) -> u64 {
        load32(context.as_ptr(), 96)
    }

    #[inline(never)]
    fn valid_access_sk_buff_remote_ip6(context: &[u8; 192]) -> u64 {
        let r1 = context.as_ptr();
        let _r0 = load32(r1, 100);
        let _r0 = load32(r1, 104);
        let _r0 = load32(r1, 108);
        load32(r1, 112)
    }

    #[inline(never)]
    fn valid_access_sk_buff_local_ip6(context: &[u8; 192]) -> u64 {
        let r1 = context.as_ptr();
        let _r0 = load32(r1, 116);
        let _r0 = load32(r1, 120);
        let _r0 = load32(r1, 124);
        load32(r1, 128)
    }

    #[inline(never)]
    fn valid_access_sk_buff_remote_port(context: &[u8; 192]) -> u64 {
        load32(context.as_ptr(), 132)
    }

    holds!(
        valid_access_sk_buff_family,
        valid_access_sk_buff_remote_ip4,
        valid_access_sk_buff_local_ip4,
        valid_access_sk_buff_remote_ip6,
        valid_access_sk_buff_local_ip6,
        valid_access_sk_buff_remote_port,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:250`, the second "valid access __sk_buff
/// remote_port": a 4-byte load of `local_port` (136) of an `sk_skb`
/// program, returned. `.result = ACCEPT`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn valid_access_sk_buff_remote_port(context: &[u8; 192]) -> u64 {
        load32(context.as_ptr(), 136)
    }

    holds!(valid_access_sk_buff_remote_port => [LinuxSafe, XDP]);
};

/// `verifier/ctx_skb.c:260` to `:314`, the fields of an `sk_skb` program:
/// a 4-byte load of `tc_classid` (72) and of `mark` (8), which the type
/// hides, a 4-byte store of 0 into `mark`, which it keeps read-only, and
/// 4-byte stores of 0 into `tc_index` (44) and `priority` (32), which it
/// writes ("invalid access of tc_classid for SK_SKB", "invalid access of
/// skb->mark for SK_SKB", "check skb->mark is not writeable by SK_SKB",
/// "check skb->tc_index is writeable by SK_SKB", "check skb->priority is
/// writeable by SK_SKB"). `.errstr = "invalid bpf_context access"`,
/// `.result = REJECT` (three times) and `.result = ACCEPT` (twice): the
/// kernel ends the load of the first three at the access and loads the
/// last two.
const _: () = {
    #[inline(never)]
    fn invalid_access_of_tc_classid_for_sk_skb() -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_access_of_skb_mark_for_sk_skb() -> u64 {
        ended()
    }

    #[inline(never)]
    fn check_skb_mark_is_not_writeable_by_sk_skb() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_skb_tc_index_is_writeable_by_sk_skb(
        context: &mut [u8; 192],
    ) -> u64 {
        let r0: u64 = 0;
        store32(context.as_mut_ptr(), 44, r0);
        r0
    }

    #[inline(never)]
    fn check_skb_priority_is_writeable_by_sk_skb(
        context: &mut [u8; 192],
    ) -> u64 {
        let r0: u64 = 0;
        store32(context.as_mut_ptr(), 32, r0);
        r0
    }

    holds!(
        check_skb_tc_index_is_writeable_by_sk_skb,
        check_skb_priority_is_writeable_by_sk_skb,
        => [LinuxSafe, XDP]
    );
    breaks!(
        invalid_access_of_tc_classid_for_sk_skb,
        invalid_access_of_skb_mark_for_sk_skb,
        check_skb_mark_is_not_writeable_by_sk_skb,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:316` to `:368`, "direct packet read for SK_SKB",
/// "direct packet write for SK_SKB" and "overlapping checks for direct
/// packet access SK_SKB": past `data + 8 <= data_end` the program loads the
/// first byte of the packet, stores the low byte of `data` there, and past
/// `data + 6 <= data_end` as well loads 2 bytes at 6. `.result = ACCEPT`:
/// the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn direct_packet_read_for_sk_skb(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn direct_packet_write_for_sk_skb(packet: &mut [u8]) -> u64 {
        let r2 = packet.as_mut_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            store8(r2, 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn overlapping_checks_for_direct_packet_access_sk_skb(
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 && 6 <= r3 {
            let _r0 = load16(r2, 6);
        }
        0
    }

    holds!(
        direct_packet_read_for_sk_skb,
        direct_packet_write_for_sk_skb,
        overlapping_checks_for_direct_packet_access_sk_skb,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:370` and `:381`, "check skb->mark is not writeable
/// by sockets" and "check skb->tc_index is not writeable by sockets": a
/// 4-byte store of the context pointer into `mark` (8) and `tc_index` (44)
/// of a `socket` program, which keeps both read-only. `.errstr =
/// "invalid bpf_context access"`, `.errstr_unpriv = "R1 leaks addr"`,
/// `.result = REJECT`: the kernel ends both loads for both loaders.
const _: () = {
    #[inline(never)]
    fn check_skb_mark_is_not_writeable_by_sockets() -> u64 {
        ended()
    }

    #[inline(never)]
    fn check_skb_tc_index_is_not_writeable_by_sockets() -> u64 {
        ended()
    }

    breaks!(
        check_skb_mark_is_not_writeable_by_sockets,
        check_skb_tc_index_is_not_writeable_by_sockets,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:392`, "check cb access: byte": 1-byte stores of 0
/// into each of the 20 bytes of `cb[0]` to `cb[4]` (48 to 67), then 1-byte
/// loads of each. `.result = ACCEPT`: the kernel loads the `socket` program
/// for both loaders.
const _: () = {
    #[inline(never)]
    #[allow(unused_assignments)]
    fn check_cb_access_byte(context: &mut [u8; 192]) -> u64 {
        let r1 = context.as_mut_ptr();
        let mut r0: u64 = 0;
        store8(r1, 48, r0);
        store8(r1, 48 + 1, r0);
        store8(r1, 48 + 2, r0);
        store8(r1, 48 + 3, r0);
        store8(r1, 52, r0);
        store8(r1, 52 + 1, r0);
        store8(r1, 52 + 2, r0);
        store8(r1, 52 + 3, r0);
        store8(r1, 56, r0);
        store8(r1, 56 + 1, r0);
        store8(r1, 56 + 2, r0);
        store8(r1, 56 + 3, r0);
        store8(r1, 60, r0);
        store8(r1, 60 + 1, r0);
        store8(r1, 60 + 2, r0);
        store8(r1, 60 + 3, r0);
        store8(r1, 64, r0);
        store8(r1, 64 + 1, r0);
        store8(r1, 64 + 2, r0);
        store8(r1, 64 + 3, r0);
        r0 = load8(r1, 48);
        r0 = load8(r1, 48 + 1);
        r0 = load8(r1, 48 + 2);
        r0 = load8(r1, 48 + 3);
        r0 = load8(r1, 52);
        r0 = load8(r1, 52 + 1);
        r0 = load8(r1, 52 + 2);
        r0 = load8(r1, 52 + 3);
        r0 = load8(r1, 56);
        r0 = load8(r1, 56 + 1);
        r0 = load8(r1, 56 + 2);
        r0 = load8(r1, 56 + 3);
        r0 = load8(r1, 60);
        r0 = load8(r1, 60 + 1);
        r0 = load8(r1, 60 + 2);
        r0 = load8(r1, 60 + 3);
        r0 = load8(r1, 64);
        r0 = load8(r1, 64 + 1);
        r0 = load8(r1, 64 + 2);
        r0 = load8(r1, 64 + 3);
        r0
    }

    holds!(check_cb_access_byte => [LinuxSafe, XDP]);
};

/// `verifier/ctx_skb.c:480` to `:562`, the byte accesses of `hash` (68) and
/// `tc_index` (44) of a `socket` program and of `cb[0]` of a `cgroup/sock`
/// program: a 1-byte store of 0 at `hash` and at `tc_index + 3`, which the
/// type keeps read-only ("__sk_buff->hash, offset 0, byte store not
/// permitted", "__sk_buff->tc_index, offset 3, byte store not permitted");
/// 1-byte loads of `hash` at 68, 69, 70 and 71, the little-endian offsets
/// of the four bytes ("check skb->hash byte load permitted" to "... 3");
/// and a 1-byte store into `cb[0]` (48), which `struct bpf_sock` lacks
/// ("check cb access: byte, wrong type"). `.errstr = "invalid bpf_context
/// access"`, `.result = REJECT` for the two stores of `hash` and
/// `tc_index` and the store of the `cgroup/sock` program, `.result =
/// ACCEPT` for the four loads: the kernel loads the four for both loaders
/// and ends the other three at the access.
const _: () = {
    #[inline(never)]
    fn sk_buff_hash_offset_0_byte_store_not_permitted() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn sk_buff_tc_index_offset_3_byte_store_not_permitted() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_skb_hash_byte_load_permitted(context: &[u8; 192]) -> u64 {
        let _r0: u64 = 0;
        load8(context.as_ptr(), 68)
    }

    #[inline(never)]
    fn check_skb_hash_byte_load_permitted_1(context: &[u8; 192]) -> u64 {
        let _r0: u64 = 0;
        load8(context.as_ptr(), 68 + 1)
    }

    #[inline(never)]
    fn check_skb_hash_byte_load_permitted_2(context: &[u8; 192]) -> u64 {
        let _r0: u64 = 0;
        load8(context.as_ptr(), 68 + 2)
    }

    #[inline(never)]
    fn check_skb_hash_byte_load_permitted_3(context: &[u8; 192]) -> u64 {
        let _r0: u64 = 0;
        load8(context.as_ptr(), 68 + 3)
    }

    #[inline(never)]
    fn check_cb_access_byte_wrong_type() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    holds!(
        check_skb_hash_byte_load_permitted,
        check_skb_hash_byte_load_permitted_1,
        check_skb_hash_byte_load_permitted_2,
        check_skb_hash_byte_load_permitted_3,
        => [LinuxSafe, XDP]
    );
    breaks!(
        sk_buff_hash_offset_0_byte_store_not_permitted,
        sk_buff_tc_index_offset_3_byte_store_not_permitted,
        check_cb_access_byte_wrong_type,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:564`, "check cb access: half": 2-byte stores of 0
/// into each half of `cb[0]` to `cb[4]` (48 to 66), then 2-byte loads of
/// each. `.result = ACCEPT`: the kernel loads the `socket` program for both
/// loaders.
const _: () = {
    #[inline(never)]
    #[allow(unused_assignments)]
    fn check_cb_access_half(context: &mut [u8; 192]) -> u64 {
        let r1 = context.as_mut_ptr();
        let mut r0: u64 = 0;
        store16(r1, 48, r0);
        store16(r1, 48 + 2, r0);
        store16(r1, 52, r0);
        store16(r1, 52 + 2, r0);
        store16(r1, 56, r0);
        store16(r1, 56 + 2, r0);
        store16(r1, 60, r0);
        store16(r1, 60 + 2, r0);
        store16(r1, 64, r0);
        store16(r1, 64 + 2, r0);
        r0 = load16(r1, 48);
        r0 = load16(r1, 48 + 2);
        r0 = load16(r1, 52);
        r0 = load16(r1, 52 + 2);
        r0 = load16(r1, 56);
        r0 = load16(r1, 56 + 2);
        r0 = load16(r1, 60);
        r0 = load16(r1, 60 + 2);
        r0 = load16(r1, 64);
        r0 = load16(r1, 64 + 2);
        r0
    }

    holds!(check_cb_access_half => [LinuxSafe, XDP]);
};

/// `verifier/ctx_skb.c:612` to `:720`, the half-word accesses: a 2-byte
/// store at `cb[0] + 1` (49) under `F_LOAD_WITH_STRICT_ALIGNMENT` ("check
/// cb access: half, unaligned"), 2-byte stores of 0 at `hash` and at
/// `tc_index + 2`, which a `socket` program keeps read-only ("check
/// __sk_buff->hash, offset 0, half store not permitted", "check
/// __sk_buff->tc_index, offset 2, half store not permitted"), 2-byte loads
/// of `hash` at 68 and 70 ("check skb->hash half load permitted" and "...
/// 2") and at the odd 69 and 71 ("check skb->hash half load not permitted,
/// unaligned 1" and "... 3", `F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`), and a
/// 2-byte store into `cb[0]` of a `cgroup/sock` program ("check cb access:
/// half, wrong type"). `.errstr = "misaligned context access"`, `.errstr
/// = "invalid bpf_context access"` and `.result = REJECT` for each but the
/// two loads at 68 and 70, `.result = ACCEPT` for those: the kernel loads
/// the two for both loaders and ends the other six at the access.
const _: () = {
    #[inline(never)]
    fn check_cb_access_half_unaligned() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_sk_buff_hash_offset_0_half_store_not_permitted() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_sk_buff_tc_index_offset_2_half_store_not_permitted() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_skb_hash_half_load_permitted(context: &[u8; 192]) -> u64 {
        let _r0: u64 = 0;
        load16(context.as_ptr(), 68)
    }

    #[inline(never)]
    fn check_skb_hash_half_load_permitted_2(context: &[u8; 192]) -> u64 {
        let _r0: u64 = 0;
        load16(context.as_ptr(), 68 + 2)
    }

    #[inline(never)]
    fn check_skb_hash_half_load_not_permitted_unaligned_1() -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn check_skb_hash_half_load_not_permitted_unaligned_3() -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn check_cb_access_half_wrong_type() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    holds!(
        check_skb_hash_half_load_permitted,
        check_skb_hash_half_load_permitted_2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        check_cb_access_half_unaligned,
        check_sk_buff_hash_offset_0_half_store_not_permitted,
        check_sk_buff_tc_index_offset_2_half_store_not_permitted,
        check_skb_hash_half_load_not_permitted_unaligned_1,
        check_skb_hash_half_load_not_permitted_unaligned_3,
        check_cb_access_half_wrong_type,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:722` to `:796`, "check cb access: word": 4-byte
/// stores of 0 into `cb[0]` to `cb[4]` and 4-byte loads of each; and "check
/// cb access: word, unaligned 1" to "4": a 4-byte store at `cb[0] + 2`,
/// `cb[4] + 1`, `cb[4] + 2` and `cb[4] + 3` (50, 65, 66, 67) under
/// `F_LOAD_WITH_STRICT_ALIGNMENT`. `.result = ACCEPT` and `.errstr =
/// "misaligned context access"`, `.result = REJECT` (four times): the
/// kernel loads the first program for both loaders and ends the other four
/// at the store.
const _: () = {
    #[inline(never)]
    #[allow(unused_assignments)]
    fn check_cb_access_word(context: &mut [u8; 192]) -> u64 {
        let r1 = context.as_mut_ptr();
        let mut r0: u64 = 0;
        store32(r1, 48, r0);
        store32(r1, 52, r0);
        store32(r1, 56, r0);
        store32(r1, 60, r0);
        store32(r1, 64, r0);
        r0 = load32(r1, 48);
        r0 = load32(r1, 52);
        r0 = load32(r1, 56);
        r0 = load32(r1, 60);
        r0 = load32(r1, 64);
        r0
    }

    #[inline(never)]
    fn check_cb_access_word_unaligned_1() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_cb_access_word_unaligned_2() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_cb_access_word_unaligned_3() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_cb_access_word_unaligned_4() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    holds!(check_cb_access_word => [LinuxSafe, XDP]);
    breaks!(
        check_cb_access_word_unaligned_1,
        check_cb_access_word_unaligned_2,
        check_cb_access_word_unaligned_3,
        check_cb_access_word_unaligned_4,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:798` to `:904`, the double-word accesses of `cb`:
/// 8-byte stores of 0 into `cb[0]` and `cb[2]` (48, 56) and 8-byte loads of
/// each ("check cb access: double"); an 8-byte store at `cb[1]` and `cb[3]`
/// (52, 60) under `F_LOAD_WITH_STRICT_ALIGNMENT` ("... double, unaligned 1"
/// and "2"); an 8-byte store and an 8-byte load at `cb[4]` (64), whose
/// second half lies past `cb` ("... double, oob 1" and "2"); an 8-byte
/// store and load of the 4-byte `ifindex` (40) ("check __sk_buff->ifindex
/// dw store not permitted", "... dw load not permitted"); an 8-byte store
/// into `cb[0]` of a `cgroup/sock` program ("check cb access: double, wrong
/// type"); and a 4-byte load at `cb[0] + 256` (304), past the struct, of a
/// `tc_act` program ("check out of range skb->cb access"). `.result =
/// ACCEPT` for the first, `.errstr = "misaligned context access"` and
/// `.errstr = "invalid bpf_context access"`, `.result = REJECT` for the
/// other eight: the kernel loads the first program for both loaders and
/// ends the other eight at the access.
const _: () = {
    #[inline(never)]
    #[allow(unused_assignments)]
    fn check_cb_access_double(context: &mut [u8; 192]) -> u64 {
        let r1 = context.as_mut_ptr();
        let mut r0: u64 = 0;
        store64(r1, 48, r0);
        store64(r1, 56, r0);
        r0 = load64(r1, 48);
        r0 = load64(r1, 56);
        r0
    }

    #[inline(never)]
    fn check_cb_access_double_unaligned_1() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_cb_access_double_unaligned_2() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_cb_access_double_oob_1() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_cb_access_double_oob_2() -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn check_sk_buff_ifindex_dw_store_not_permitted() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_sk_buff_ifindex_dw_load_not_permitted() -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn check_cb_access_double_wrong_type() -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_out_of_range_skb_cb_access() -> u64 {
        ended()
    }

    holds!(check_cb_access_double => [LinuxSafe, XDP]);
    breaks!(
        check_cb_access_double_unaligned_1,
        check_cb_access_double_unaligned_2,
        check_cb_access_double_oob_1,
        check_cb_access_double_oob_2,
        check_sk_buff_ifindex_dw_store_not_permitted,
        check_sk_buff_ifindex_dw_load_not_permitted,
        check_cb_access_double_wrong_type,
        check_out_of_range_skb_cb_access,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:906` and `:927`, "write skb fields from socket
/// prog" and "write skb fields from tc_cls_act prog": a `socket` program
/// loads `cb[4]` (64) and `tc_index` (44), each followed by `if r0 >= 0`,
/// which jumps over the load of `mark` (8) and the store of the context
/// pointer into `cb[0]` (48), then stores the context pointer into `cb[2]`
/// (56); a `tc` program loads `cb[0]` into `mark`, `tc_index` into itself
/// and into `cb[3]` (60), and the 8-byte `tstamp` (152) into itself.
/// `.result = ACCEPT`, `.errstr_unpriv = "R1 leaks addr"`, `.result_unpriv
/// = REJECT` and `.result = ACCEPT` for the `tc` program, which the
/// unprivileged loader leaves aside: the kernel ends the load of the first
/// for the unprivileged loader and loads the second.
const _: () = {
    #[inline(never)]
    #[allow(unused_comparisons)]
    #[allow(unused_assignments)]
    fn write_skb_fields_from_socket_prog(context: &mut [u8; 192]) -> u64 {
        let r1 = context.as_mut_ptr();
        let mut r0 = load32(r1, 64);
        'l0: {
            if r0 >= 0 {
                break 'l0;
            }
            r0 = load32(r1, 8);
        }
        r0 = load32(r1, 44);
        'l1: {
            if r0 >= 0 {
                break 'l1;
            }
            store32(r1, 48, address(r1));
        }
        store32(r1, 56, address(r1));
        r0
    }

    #[inline(never)]
    fn write_skb_fields_from_tc_cls_act_prog(context: &mut [u8; 192]) -> u64 {
        let r1 = context.as_mut_ptr();
        let mut r0 = load32(r1, 48);
        store32(r1, 8, r0);
        r0 = load32(r1, 44);
        store32(r1, 44, r0);
        store32(r1, 60, r0);
        r0 = load64(r1, 152);
        store64(r1, 152, r0);
        r0
    }

    holds!(write_skb_fields_from_tc_cls_act_prog => [LinuxSafe, XDP]);
    breaks!(write_skb_fields_from_socket_prog => [LinuxSafe, XDP]);
};

/// `verifier/ctx_skb.c:951`, "check skb->data half load not permitted": a
/// 2-byte load of the low half of `data` (76) of a `socket` program.
/// `.errstr = "invalid bpf_context access"`, `.result = REJECT`: the kernel
/// ends the load at the load.
const _: () = {
    #[inline(never)]
    fn check_skb_data_half_load_not_permitted() -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    breaks!(check_skb_data_half_load_not_permitted => [LinuxSafe, XDP]);
};

/// `verifier/ctx_skb.c:967` to `:1048`, the first "read gso_segs from
/// CGROUP_SKB", "write gso_segs from CGROUP_SKB", "read gso_segs from CLS",
/// the first "read gso_size from CGROUP_SKB", "write gso_size from
/// CGROUP_SKB" and "read gso_size from CLS": 4-byte loads into `r0` of
/// `gso_segs` (164) and `gso_size` (176) of a `cgroup/skb` and a `tc`
/// program, and 4-byte stores of 0 into both of a `cgroup/skb` program,
/// which keeps them read-only. `.result = ACCEPT` for the loads, `.result =
/// REJECT`, `.result_unpriv = REJECT`, `.errstr = "invalid bpf_context
/// access off=164 size=4"` and `"... off=176 size=4"` for the stores: the
/// kernel loads the four loads, the `cgroup/skb` ones for both loaders, and
/// ends the two stores at the store.
const _: () = {
    #[inline(never)]
    fn read_gso_segs_from_cgroup_skb(context: &[u8; 192]) -> u64 {
        let _r0 = load32(context.as_ptr(), 164);
        0
    }

    #[inline(never)]
    fn write_gso_segs_from_cgroup_skb() -> u64 {
        let _r0: u64 = 0;
        ended();
        0
    }

    #[inline(never)]
    fn read_gso_segs_from_cls(context: &[u8; 192]) -> u64 {
        let _r0 = load32(context.as_ptr(), 164);
        0
    }

    #[inline(never)]
    fn read_gso_size_from_cgroup_skb(context: &[u8; 192]) -> u64 {
        let _r0 = load32(context.as_ptr(), 176);
        0
    }

    #[inline(never)]
    fn write_gso_size_from_cgroup_skb() -> u64 {
        let _r0: u64 = 0;
        ended();
        0
    }

    #[inline(never)]
    fn read_gso_size_from_cls(context: &[u8; 192]) -> u64 {
        let _r0 = load32(context.as_ptr(), 176);
        0
    }

    holds!(
        read_gso_segs_from_cgroup_skb,
        read_gso_segs_from_cls,
        read_gso_size_from_cgroup_skb,
        read_gso_size_from_cls,
        => [LinuxSafe, XDP]
    );
    breaks!(
        write_gso_segs_from_cgroup_skb,
        write_gso_size_from_cgroup_skb,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:978` and `:1025`, the second "read gso_segs from
/// CGROUP_SKB" and "read gso_size from CGROUP_SKB": the 4-byte loads of
/// `gso_segs` (164) and `gso_size` (176) land in `r1`, the register that
/// held the context. `.result = ACCEPT`: the kernel loads both programs
/// for both loaders.
const _: () = {
    #[inline(never)]
    fn read_gso_segs_from_cgroup_skb(context: &[u8; 192]) -> u64 {
        let r1 = context.as_ptr();
        let _r1 = load32(r1, 164);
        0
    }

    #[inline(never)]
    fn read_gso_size_from_cgroup_skb(context: &[u8; 192]) -> u64 {
        let r1 = context.as_ptr();
        let _r1 = load32(r1, 176);
        0
    }

    holds!(
        read_gso_segs_from_cgroup_skb,
        read_gso_size_from_cgroup_skb,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:1061` to `:1119`, "padding after gso_size is not
/// accessible", the first "read hwtstamp from CGROUP_SKB", "write hwtstamp
/// from CGROUP_SKB" and "read hwtstamp from CLS": a 4-byte load at
/// `offsetofend(struct __sk_buff, gso_size)` (180) of a `tc` program, the
/// 8-byte load of `hwtstamp` (184) of a `cgroup/skb` and a `tc` program,
/// and an 8-byte store of 0 into it of a `cgroup/skb` program. `.errstr =
/// "invalid bpf_context access off=180 size=4"` and `"... off=184
/// size=8"`, `.result = REJECT`, for the padding and the store, `.result =
/// ACCEPT` for the loads: the kernel ends the first and the third at the
/// access and loads the other two.
const _: () = {
    #[inline(never)]
    fn padding_after_gso_size_is_not_accessible() -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn read_hwtstamp_from_cgroup_skb(context: &[u8; 192]) -> u64 {
        let _r0 = load64(context.as_ptr(), 184);
        0
    }

    #[inline(never)]
    fn write_hwtstamp_from_cgroup_skb() -> u64 {
        let _r0: u64 = 0;
        ended();
        0
    }

    #[inline(never)]
    fn read_hwtstamp_from_cls(context: &[u8; 192]) -> u64 {
        let _r0 = load64(context.as_ptr(), 184);
        0
    }

    holds!(
        read_hwtstamp_from_cgroup_skb,
        read_hwtstamp_from_cls,
        => [LinuxSafe, XDP]
    );
    breaks!(
        padding_after_gso_size_is_not_accessible,
        write_hwtstamp_from_cgroup_skb,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:1085`, the second "read hwtstamp from CGROUP_SKB":
/// the 8-byte load of `hwtstamp` (184) lands in `r1`. `.result = ACCEPT`:
/// the kernel loads the program for both loaders.
const _: () = {
    #[inline(never)]
    fn read_hwtstamp_from_cgroup_skb(context: &[u8; 192]) -> u64 {
        let r1 = context.as_ptr();
        let _r1 = load64(r1, 184);
        0
    }

    holds!(read_hwtstamp_from_cgroup_skb => [LinuxSafe, XDP]);
};

/// `verifier/ctx_skb.c:1121` to `:1151`, "check wire_len is not readable by
/// sockets", "check wire_len is readable by tc classifier" and "check
/// wire_len is not writable by tc classifier": a 4-byte load of `wire_len`
/// (160) of a `socket` program, which hides it, and of a `tc` program,
/// returned, and a 4-byte store of the context pointer into it of a `tc`
/// program, which keeps it read-only. `.errstr = "invalid bpf_context
/// access"`, `.result = REJECT` for the first and third, `.result =
/// ACCEPT` for the second: the kernel ends the first and the third at the
/// access and loads the second.
const _: () = {
    #[inline(never)]
    fn check_wire_len_is_not_readable_by_sockets() -> u64 {
        ended()
    }

    #[inline(never)]
    fn check_wire_len_is_readable_by_tc_classifier(context: &[u8; 192]) -> u64 {
        load32(context.as_ptr(), 160)
    }

    #[inline(never)]
    fn check_wire_len_is_not_writable_by_tc_classifier() -> u64 {
        ended()
    }

    holds!(check_wire_len_is_readable_by_tc_classifier => [LinuxSafe, XDP]);
    breaks!(
        check_wire_len_is_not_readable_by_sockets,
        check_wire_len_is_not_writable_by_tc_classifier,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:1153` and `:1175`, "pkt > pkt_end taken check" and
/// "pkt_end < pkt taken check" of an `sk_skb` program: `r3 = data + 42`
/// and `r1 = 0`; past `r3 <= data_end` the program moves `r1` to `data +
/// 14`, and the same comparison of `r3` with `data_end`, spelled `r3 > r2`
/// and `r2 < r3`, guards a 2-byte load at `r1 + 9`, so the path that keeps
/// the scalar 0 in `r1` takes the jump over the load.
/// `F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`, `.result = ACCEPT`: the kernel
/// loads both programs.
const _: () = {
    #[inline(never)]
    fn pkt_pkt_end_taken_check(packet: &[u8]) -> u64 {
        let r2 = packet.len();
        let mut r4 = packet.as_ptr();
        let r3 = 42;
        let mut r1 = ptr::null::<u8>();
        'insn8: {
            if r3 > r2 {
                break 'insn8;
            }
            r4 = r4.wrapping_add(14);
            r1 = r4;
        }
        if r3 <= r2 {
            let _r2 = load16(r1, 9);
        }
        0
    }

    #[inline(never)]
    fn pkt_end_pkt_taken_check(packet: &[u8]) -> u64 {
        let r2 = packet.len();
        let mut r4 = packet.as_ptr();
        let r3 = 42;
        let mut r1 = ptr::null::<u8>();
        'insn8: {
            if r3 > r2 {
                break 'insn8;
            }
            r4 = r4.wrapping_add(14);
            r1 = r4;
        }
        if r2 >= r3 {
            let _r2 = load16(r1, 9);
        }
        0
    }

    holds!(
        pkt_pkt_end_taken_check,
        pkt_end_pkt_taken_check,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_sk_lookup.c:2`, "valid 1,2,4,8-byte reads from
/// bpf_sk_lookup": every 1-, 2- and 4-byte read inside the 4-byte fields
/// `family` (8), `protocol` (12), `remote_ip4` (16), `remote_port` (36,
/// with the 16 bits after it), `local_ip4` (40), `local_port` (60) and
/// `ingress_ifindex` (64) and inside the 16-byte `remote_ip6` (20) and
/// `local_ip6` (44), then the 8-byte read of `sk` (0), and `w0 = 0`.
/// `.result = ACCEPT`: the kernel loads the `sk_lookup` program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro word($r1:ident, $field:literal) {
        let _r0 = load8($r1, $field);
        let _r0 = load8($r1, $field + 1);
        let _r0 = load8($r1, $field + 2);
        let _r0 = load8($r1, $field + 3);
        let _r0 = load16($r1, $field);
        let _r0 = load16($r1, $field + 2);
        let _r0 = load32($r1, $field);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro address6($r1:ident, $field:literal) {
        let _r0 = load8($r1, $field);
        let _r0 = load8($r1, $field + 1);
        let _r0 = load8($r1, $field + 2);
        let _r0 = load8($r1, $field + 3);
        let _r0 = load8($r1, $field + 4);
        let _r0 = load8($r1, $field + 5);
        let _r0 = load8($r1, $field + 6);
        let _r0 = load8($r1, $field + 7);
        let _r0 = load8($r1, $field + 8);
        let _r0 = load8($r1, $field + 9);
        let _r0 = load8($r1, $field + 10);
        let _r0 = load8($r1, $field + 11);
        let _r0 = load8($r1, $field + 12);
        let _r0 = load8($r1, $field + 13);
        let _r0 = load8($r1, $field + 14);
        let _r0 = load8($r1, $field + 15);
        let _r0 = load16($r1, $field);
        let _r0 = load16($r1, $field + 2);
        let _r0 = load16($r1, $field + 4);
        let _r0 = load16($r1, $field + 6);
        let _r0 = load16($r1, $field + 8);
        let _r0 = load16($r1, $field + 10);
        let _r0 = load16($r1, $field + 12);
        let _r0 = load16($r1, $field + 14);
        let _r0 = load32($r1, $field);
        let _r0 = load32($r1, $field + 4);
        let _r0 = load32($r1, $field + 8);
        let _r0 = load32($r1, $field + 12);
    }

    #[inline(never)]
    fn valid_1_2_4_8_byte_reads_from_bpf_sk_lookup(context: &[u8; 72]) -> u64 {
        let r1 = context.as_ptr();
        word!(r1, 8);
        word!(r1, 12);
        word!(r1, 16);
        address6!(r1, 20);
        word!(r1, 36);
        word!(r1, 40);
        address6!(r1, 44);
        word!(r1, 60);
        word!(r1, 64);
        let _r0 = load64(r1, 0);
        u64::from(0_u32)
    }

    holds!(valid_1_2_4_8_byte_reads_from_bpf_sk_lookup => [LinuxSafe, XDP]);
};

/// `verifier/ctx_sk_lookup.c:264` to `:532`, the reads and writes of
/// `struct bpf_sk_lookup` the `sk_lookup` program type ends: an 8-byte read
/// of each 4-byte field and of the 16-byte addresses (`family` 8,
/// `protocol` 12, `remote_ip4` 16, `remote_ip6` 20, `remote_port` 36,
/// `local_ip4` 40, `local_ip6` 44, `local_port` 60, `ingress_ifindex` 64);
/// a 4-, 2- and 1-byte read of the 8-byte `sk` (0); a 4-byte read at
/// `sizeof(struct bpf_sk_lookup)` (72); 4-byte reads at the unaligned 1 and
/// 2; 8-, 4-, 2- and 1-byte writes of `0xcafe4a11` at 0, and a 4-byte write
/// at 72; each followed by `w0 = 0`. `.errstr = "invalid bpf_context
/// access"`, `.result = REJECT`: the kernel ends each load at the access.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro read_ended($($line:literal $name:ident;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let _r0 = ended();
                u64::from(0_u32)
            }

            breaks!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro write_ended($($line:literal $name:ident;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let _r0 = i64::from(0xcafe4a11_u32.cast_signed()).cast_unsigned();
                ended();
                u64::from(0_u32)
            }

            breaks!($name => [LinuxSafe, XDP]);
        )+
    }

    read_ended! {
        264 invalid_8_byte_read_from_bpf_sk_lookup_family_field;
        277 invalid_8_byte_read_from_bpf_sk_lookup_protocol_field;
        291 invalid_8_byte_read_from_bpf_sk_lookup_remote_ip4_field;
        304 invalid_8_byte_read_from_bpf_sk_lookup_remote_ip6_field;
        318 invalid_8_byte_read_from_bpf_sk_lookup_remote_port_field;
        332 invalid_8_byte_read_from_bpf_sk_lookup_local_ip4_field;
        345 invalid_8_byte_read_from_bpf_sk_lookup_local_ip6_field;
        359 invalid_8_byte_read_from_bpf_sk_lookup_local_port_field;
        373 invalid_8_byte_read_from_bpf_sk_lookup_ingress_ifindex_field;
        388 invalid_4_byte_read_from_bpf_sk_lookup_sk_field;
        401 invalid_2_byte_read_from_bpf_sk_lookup_sk_field;
        414 invalid_1_byte_read_from_bpf_sk_lookup_sk_field;
        428 invalid_4_byte_read_past_end_of_bpf_sk_lookup;
        441 invalid_4_byte_unaligned_read_from_bpf_sk_lookup_at_odd_offset;
        454 invalid_4_byte_unaligned_read_from_bpf_sk_lookup_at_even_offset;
    }

    write_ended! {
        468 invalid_8_byte_write_to_bpf_sk_lookup;
        481 invalid_4_byte_write_to_bpf_sk_lookup;
        494 invalid_2_byte_write_to_bpf_sk_lookup;
        507 invalid_1_byte_write_to_bpf_sk_lookup;
        520 invalid_4_byte_write_past_end_of_bpf_sk_lookup;
    }
};

/// `verifier/perf_event_sample_period.c:2` to `:58`, "check
/// bpf_perf_event_data->sample_period byte load permitted", "half load
/// permitted", "word load permitted" and "dword load permitted": 1-, 2-, 4-
/// and 8-byte loads of the 8-byte `sample_period` (168) of a `perf_event`
/// program at its little-endian offset, returned. `.result = ACCEPT`: the
/// kernel loads each program.
const _: () = {
    #[inline(never)]
    fn check_bpf_perf_event_data_sample_period_byte_load_permitted(
        context: &[u8; 184],
    ) -> u64 {
        let _r0: u64 = 0;
        load8(context.as_ptr(), 168)
    }

    #[inline(never)]
    fn check_bpf_perf_event_data_sample_period_half_load_permitted(
        context: &[u8; 184],
    ) -> u64 {
        let _r0: u64 = 0;
        load16(context.as_ptr(), 168)
    }

    #[inline(never)]
    fn check_bpf_perf_event_data_sample_period_word_load_permitted(
        context: &[u8; 184],
    ) -> u64 {
        let _r0: u64 = 0;
        load32(context.as_ptr(), 168)
    }

    #[inline(never)]
    fn check_bpf_perf_event_data_sample_period_dword_load_permitted(
        context: &[u8; 184],
    ) -> u64 {
        let _r0: u64 = 0;
        load64(context.as_ptr(), 168)
    }

    holds!(
        check_bpf_perf_event_data_sample_period_byte_load_permitted,
        check_bpf_perf_event_data_sample_period_half_load_permitted,
        check_bpf_perf_event_data_sample_period_word_load_permitted,
        check_bpf_perf_event_data_sample_period_dword_load_permitted,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/wide_access.c:1` to `:82`, the 8-byte stores of 1
/// (`BPF_SOCK_ADDR_STORE`) and the 8-byte loads followed by `r0 = 1`
/// (`BPF_SOCK_ADDR_LOAD`) at `user_ip6[0]` to `[3]` (8, 12, 16, 20) and
/// `msg_src_ip6[0]` to `[3]` (44, 48, 52, 56) of the `struct bpf_sock_addr`
/// of a `cgroup/sendmsg6` program: the kernel admits an 8-byte access that
/// starts on an 8-byte boundary and stays inside the address. Each row
/// spells one program: its line, its name, the offset and its verdict.
/// `.result = ACCEPT` for `user_ip6[0]`, `user_ip6[2]` and
/// `msg_src_ip6[1]`; `.result = REJECT`, `.errstr = "invalid bpf_context
/// access off=12 size=8"` and the like for the other five, three of them
/// `F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`: the kernel loads three programs of
/// each kind and ends five of each at the access.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro store($(
        $line:literal $name:ident => $off:literal, $verdict:ident;
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &mut [u8; 72]) -> u64 {
                let r0: u64 = 1;
                store64(context.as_mut_ptr(), $off, r0);
                r0
            }

            $verdict!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro store_ended($($line:literal $name:ident => $off:literal;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let r0: u64 = 1;
                ended();
                r0
            }

            breaks!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro load($(
        $line:literal $name:ident => $off:literal, $verdict:ident;
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &[u8; 72]) -> u64 {
                let _r0 = load64(context.as_ptr(), $off);
                1
            }

            $verdict!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro load_ended($($line:literal $name:ident => $off:literal;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let _r0 = ended();
                1
            }

            breaks!($name => [LinuxSafe, XDP]);
        )+
    }

    store! {
        18 wide_store_to_bpf_sock_addr_user_ip6_0 => 8, holds;
        23 wide_store_to_bpf_sock_addr_user_ip6_2 => 16, holds;
        33 wide_store_to_bpf_sock_addr_msg_src_ip6_1 => 48, holds;
    }

    store_ended! {
        20 wide_store_to_bpf_sock_addr_user_ip6_1 => 12;
        25 wide_store_to_bpf_sock_addr_user_ip6_3 => 20;
        30 wide_store_to_bpf_sock_addr_msg_src_ip6_0 => 44;
        35 wide_store_to_bpf_sock_addr_msg_src_ip6_2 => 52;
        38 wide_store_to_bpf_sock_addr_msg_src_ip6_3 => 56;
    }

    load! {
        60 wide_load_from_bpf_sock_addr_user_ip6_0 => 8, holds;
        65 wide_load_from_bpf_sock_addr_user_ip6_2 => 16, holds;
        75 wide_load_from_bpf_sock_addr_msg_src_ip6_1 => 48, holds;
    }

    load_ended! {
        62 wide_load_from_bpf_sock_addr_user_ip6_1 => 12;
        67 wide_load_from_bpf_sock_addr_user_ip6_3 => 20;
        72 wide_load_from_bpf_sock_addr_msg_src_ip6_0 => 44;
        77 wide_load_from_bpf_sock_addr_msg_src_ip6_2 => 52;
        80 wide_load_from_bpf_sock_addr_msg_src_ip6_3 => 56;
    }
};

/// `prog_tests/raw_tp_writable_reject_bad_access.c:30`,
/// `raw_tp_writable_reject_bad_access/past_end` and
/// `raw_tp_writable_reject_bad_access/negative_var_off_past_end`: a
/// `BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE` program takes its buffer (`r6`,
/// the first argument) and loads 1 byte at `sizeof(struct
/// bpf_testmod_test_writable_ctx)`, one byte past the 8 bytes of the
/// buffer; the second program moves the buffer by -8 first and loads at
/// `sizeof(struct bpf_testmod_test_writable_ctx) + 8`, the same byte.
/// `ASSERT_GE(bpf_fd, 0)` for the load, the kernel recording the 9 bytes the
/// program reaches (`max_tp_access`), then `ASSERT_EQ(tp_fd, -EINVAL)` for
/// `bpf_raw_tracepoint_open` on `bpf_testmod_test_writable_bare_tp`, whose
/// buffer holds the 8 bytes: the kernel ends each program on that
/// tracepoint.
const _: () = {
    #[inline(never)]
    fn raw_tp_writable_reject_bad_access_past_end(
        tp_buffer: &mut [u8; 8],
    ) -> u64 {
        let r6 = tp_buffer.as_mut_ptr();
        load8(r6, 8)
    }

    #[inline(never)]
    fn raw_tp_writable_reject_bad_access_negative_var_off_past_end(
        tp_buffer: &mut [u8; 8],
    ) -> u64 {
        let mut r6 = tp_buffer.as_mut_ptr();
        r6 = r6.wrapping_sub(8);
        load8(r6, 16)
    }

    breaks!(
        raw_tp_writable_reject_bad_access_past_end,
        raw_tp_writable_reject_bad_access_negative_var_off_past_end,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/raw_tp_writable_test_run.c:8`, `raw_tp_writable_test_run`:
/// `trace_program`, a `BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE` program on
/// `bpf_test_finish`, whose buffer holds the `int` the run answers
/// (`sizeof(int)`, 4 bytes), loads the 4 bytes and stores 42 into them, and
/// `skb_program`, a `BPF_PROG_TYPE_SOCKET_FILTER` program, returns 0.
/// `CHECK(bpf_fd < 0)` and `CHECK(filter_fd < 0)`, with the run answering 42
/// under the tracepoint and 0 without it: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn raw_tp_writable_test_run_trace_program(tp_buffer: &mut [u8; 4]) -> u64 {
        let r6 = tp_buffer.as_mut_ptr();
        let _r0 = load32(r6, 0);
        let r0: u64 = 42;
        store32(r6, 0, r0);
        r0
    }

    #[inline(never)]
    fn raw_tp_writable_test_run_skb_program() -> u64 {
        0
    }

    holds!(
        raw_tp_writable_test_run_trace_program,
        raw_tp_writable_test_run_skb_program,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/ctx_rewrite.c:67` to `:209` and `:706` to `:797`, the
/// `test_cases[]` of `ctx_rewrite`: for each context field the case names, the
/// program `r2 = *(size *)(r1 + off); r0 = 0; exit` (`LDX`, `ldx`), the
/// program `r2 = 0; *(size *)(r1 + off) = r2; r0 = 0; exit` (`STX`, `stx`) and
/// the program `*(size *)(r1 + off) = 42; r0 = 0; exit` (`ST`, `st`), `size`
/// the size of the field and `off` its `offsetof`, loaded as the program type
/// of the case (`sched_cls` on `struct __sk_buff`, `cgroup/sock` on `struct
/// bpf_sock`, `sockops` on `struct bpf_sock_ops`, `cgroup/sysctl` on `struct
/// bpf_sysctl`, `cgroup/sockopt` on `struct bpf_sockopt` with the
/// `expected_attach_type` of the case); a case without `.write` loads `LDX`
/// alone, and `SCHED_CLS.queue_mapping.ushrt_max` loads `ST` alone with the
/// immediate `USHRT_MAX`, which the kernel rewrites to `goto pc+0`. Each row
/// spells one program: the line of its case, its name (the case and the
/// load), its exit (`plain` for `sched_cls`, `bounded` for the program types
/// whose return the kernel bounds to `[0, 1]`), the size of the context and
/// the access at the field offset.
/// `match_program` loads each program and reports `Can't load program` where
/// the kernel ends it, then matches the rewrite `convert_ctx_access` makes
/// (`$dst = *(u32 *)($ctx + sk_buff::priority);` and the like): the kernel
/// loads the 52 programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro exit {
        (plain, $r0:ident) => {
            $r0
        },
        (bounded, $r0:ident) => {
            bounded($r0, 0, 1)
        },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro ldx($(
        $line:literal $name:ident: $ret:ident [$n:literal]
            $load:ident($off:literal);
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &[u8; $n]) -> u64 {
                let _r2 = $load(context.as_ptr(), $off);
                let r0: u64 = 0;
                exit!($ret, r0)
            }
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro stx($(
        $line:literal $name:ident: $ret:ident [$n:literal]
            $store:ident($off:literal);
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &mut [u8; $n]) -> u64 {
                let r2: u64 = 0;
                $store(context.as_mut_ptr(), $off, r2);
                let r0: u64 = 0;
                exit!($ret, r0)
            }
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro st($(
        $line:literal $name:ident: $ret:ident [$n:literal]
            $store:ident($off:literal) = $imm:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &mut [u8; $n]) -> u64 {
                $store(context.as_mut_ptr(), $off, $imm);
                let r0: u64 = 0;
                exit!($ret, r0)
            }
        )+
    }

    ldx! {
    71 ctx_rewrite_sched_cls_tstamp_ldx: plain [192] load64(152);
    89 ctx_rewrite_sched_cls_priority_ldx: plain [192] load32(32);
    94 ctx_rewrite_sched_cls_mark_ldx: plain [192] load32(8);
    99 ctx_rewrite_sched_cls_cb_0_ldx: plain [192] load32(48);
    104 ctx_rewrite_sched_cls_tc_classid_ldx: plain [192] load32(72);
    109 ctx_rewrite_sched_cls_tc_index_ldx: plain [192] load32(44);
    114 ctx_rewrite_sched_cls_queue_mapping_ldx: plain [192] load32(12);
    127 ctx_rewrite_cgroup_sock_bound_dev_if_ldx: bounded [80] load32(0);
    132 ctx_rewrite_cgroup_sock_mark_ldx: bounded [80] load32(16);
    137 ctx_rewrite_cgroup_sock_priority_ldx: bounded [80] load32(20);
    142 ctx_rewrite_sock_ops_replylong_0_ldx: bounded [224] load32(4);
    147 ctx_rewrite_cgroup_sysctl_file_pos_ldx: bounded [8] load32(4);
    165 ctx_rewrite_cgroup_sockopt_sk_ldx: bounded [40] load64(0);
    170 ctx_rewrite_cgroup_sockopt_level_ldx: bounded [40] load32(24);
    176 ctx_rewrite_cgroup_sockopt_optname_ldx: bounded [40] load32(28);
    182 ctx_rewrite_cgroup_sockopt_optlen_ldx: bounded [40] load32(32);
    188 ctx_rewrite_cgroup_sockopt_retval_ldx: bounded [40] load32(36);
    200 ctx_rewrite_cgroup_sockopt_optval_ldx: bounded [40] load64(8);
    205 ctx_rewrite_cgroup_sockopt_optval_end_ldx: bounded [40] load64(16);
    }

    stx! {
    71 ctx_rewrite_sched_cls_tstamp_stx: plain [192] store64(152);
    89 ctx_rewrite_sched_cls_priority_stx: plain [192] store32(32);
    94 ctx_rewrite_sched_cls_mark_stx: plain [192] store32(8);
    99 ctx_rewrite_sched_cls_cb_0_stx: plain [192] store32(48);
    104 ctx_rewrite_sched_cls_tc_classid_stx: plain [192] store32(72);
    109 ctx_rewrite_sched_cls_tc_index_stx: plain [192] store32(44);
    114 ctx_rewrite_sched_cls_queue_mapping_stx: plain [192] store32(12);
    127 ctx_rewrite_cgroup_sock_bound_dev_if_stx: bounded [80] store32(0);
    132 ctx_rewrite_cgroup_sock_mark_stx: bounded [80] store32(16);
    137 ctx_rewrite_cgroup_sock_priority_stx: bounded [80] store32(20);
    142 ctx_rewrite_sock_ops_replylong_0_stx: bounded [224] store32(4);
    147 ctx_rewrite_cgroup_sysctl_file_pos_stx: bounded [8] store32(4);
    170 ctx_rewrite_cgroup_sockopt_level_stx: bounded [40] store32(24);
    176 ctx_rewrite_cgroup_sockopt_optname_stx: bounded [40] store32(28);
    182 ctx_rewrite_cgroup_sockopt_optlen_stx: bounded [40] store32(32);
    188 ctx_rewrite_cgroup_sockopt_retval_stx: bounded [40] store32(36);
    }

    st! {
    71 ctx_rewrite_sched_cls_tstamp_st: plain [192] store64(152) = 42;
    89 ctx_rewrite_sched_cls_priority_st: plain [192] store32(32) = 42;
    94 ctx_rewrite_sched_cls_mark_st: plain [192] store32(8) = 42;
    99 ctx_rewrite_sched_cls_cb_0_st: plain [192] store32(48) = 42;
    104 ctx_rewrite_sched_cls_tc_classid_st: plain [192] store32(72) = 42;
    109 ctx_rewrite_sched_cls_tc_index_st: plain [192] store32(44) = 42;
    114 ctx_rewrite_sched_cls_queue_mapping_st: plain [192] store32(12) = 42;
    122 ctx_rewrite_sched_cls_queue_mapping_ushrt_max_st: plain
        [192] store32(12) = 65535;
    127 ctx_rewrite_cgroup_sock_bound_dev_if_st: bounded [80] store32(0) = 42;
    132 ctx_rewrite_cgroup_sock_mark_st: bounded [80] store32(16) = 42;
    137 ctx_rewrite_cgroup_sock_priority_st: bounded [80] store32(20) = 42;
    142 ctx_rewrite_sock_ops_replylong_0_st: bounded [224] store32(4) = 42;
    147 ctx_rewrite_cgroup_sysctl_file_pos_st: bounded [8] store32(4) = 42;
    170 ctx_rewrite_cgroup_sockopt_level_st: bounded [40] store32(24) = 42;
    176 ctx_rewrite_cgroup_sockopt_optname_st: bounded [40] store32(28) = 42;
    182 ctx_rewrite_cgroup_sockopt_optlen_st: bounded [40] store32(32) = 42;
    188 ctx_rewrite_cgroup_sockopt_retval_st: bounded [40] store32(36) = 42;
    }

    holds!(
        ctx_rewrite_sched_cls_tstamp_ldx,
        ctx_rewrite_sched_cls_tstamp_stx,
        ctx_rewrite_sched_cls_tstamp_st,
        ctx_rewrite_sched_cls_priority_ldx,
        ctx_rewrite_sched_cls_priority_stx,
        ctx_rewrite_sched_cls_priority_st,
        ctx_rewrite_sched_cls_mark_ldx,
        ctx_rewrite_sched_cls_mark_stx,
        ctx_rewrite_sched_cls_mark_st,
        ctx_rewrite_sched_cls_cb_0_ldx,
        ctx_rewrite_sched_cls_cb_0_stx,
        ctx_rewrite_sched_cls_cb_0_st,
        ctx_rewrite_sched_cls_tc_classid_ldx,
        ctx_rewrite_sched_cls_tc_classid_stx,
        ctx_rewrite_sched_cls_tc_classid_st,
        ctx_rewrite_sched_cls_tc_index_ldx,
        ctx_rewrite_sched_cls_tc_index_stx,
        ctx_rewrite_sched_cls_tc_index_st,
        ctx_rewrite_sched_cls_queue_mapping_ldx,
        ctx_rewrite_sched_cls_queue_mapping_stx,
        ctx_rewrite_sched_cls_queue_mapping_st,
        ctx_rewrite_sched_cls_queue_mapping_ushrt_max_st,
        ctx_rewrite_cgroup_sock_bound_dev_if_ldx,
        ctx_rewrite_cgroup_sock_bound_dev_if_stx,
        ctx_rewrite_cgroup_sock_bound_dev_if_st,
        ctx_rewrite_cgroup_sock_mark_ldx,
        ctx_rewrite_cgroup_sock_mark_stx,
        ctx_rewrite_cgroup_sock_mark_st,
        ctx_rewrite_cgroup_sock_priority_ldx,
        ctx_rewrite_cgroup_sock_priority_stx,
        ctx_rewrite_cgroup_sock_priority_st,
        ctx_rewrite_sock_ops_replylong_0_ldx,
        ctx_rewrite_sock_ops_replylong_0_stx,
        ctx_rewrite_sock_ops_replylong_0_st,
        ctx_rewrite_cgroup_sysctl_file_pos_ldx,
        ctx_rewrite_cgroup_sysctl_file_pos_stx,
        ctx_rewrite_cgroup_sysctl_file_pos_st,
        ctx_rewrite_cgroup_sockopt_sk_ldx,
        ctx_rewrite_cgroup_sockopt_level_ldx,
        ctx_rewrite_cgroup_sockopt_level_stx,
        ctx_rewrite_cgroup_sockopt_level_st,
        ctx_rewrite_cgroup_sockopt_optname_ldx,
        ctx_rewrite_cgroup_sockopt_optname_stx,
        ctx_rewrite_cgroup_sockopt_optname_st,
        ctx_rewrite_cgroup_sockopt_optlen_ldx,
        ctx_rewrite_cgroup_sockopt_optlen_stx,
        ctx_rewrite_cgroup_sockopt_optlen_st,
        ctx_rewrite_cgroup_sockopt_retval_ldx,
        ctx_rewrite_cgroup_sockopt_retval_stx,
        ctx_rewrite_cgroup_sockopt_retval_st,
        ctx_rewrite_cgroup_sockopt_optval_ldx,
        ctx_rewrite_cgroup_sockopt_optval_end_ldx,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/sock_create.c:27` to `:251`, the `cgroup/sock` programs of
/// `tests[]` on `struct bpf_sock` (`bound_dev_if` 0, `family` 4, `type` 8,
/// `protocol` 12, `mark` 16, `priority` 20), each loaded by `load_prog` with
/// its `expected_attach_type` (`BPF_CGROUP_INET_SOCK_CREATE`, or 0 for the
/// last): `r3 = 123` stored at `priority` ("AF_INET set priority", "AF_INET6
/// set priority"); the low 32 bits of `bpf_get_current_uid_gid()`, or 666
/// where they hold 0, stored at `mark` ("AF_INET set mark", "AF_INET6 set
/// mark"); `r3 = 1` stored at `bound_dev_if` ("AF_INET bound to iface",
/// "AF_INET6 bound to iface"); 2-byte loads of `family`, `type` and
/// `protocol` compared with `AF_INET` (2) or `AF_INET6` (10), `SOCK_DGRAM` (2)
/// and `IPPROTO_ICMP` (1) or `IPPROTO_ICMPV6` (58), returning 0 where all three
/// match and 1 otherwise ("block AF_INET, SOCK_DGRAM, IPPROTO_ICMP socket",
/// "block AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6 socket"); and `r0 = 1; exit`
/// ("load w/o expected_attach_type (compat mode)"). Every other program
/// returns 1. `run_test` fails where `load_prog` answers a negative fd
/// (`ASSERT_OK(run_test(cgroup_fd, &tests[i]), tests[i].descr)`): the kernel
/// loads the nine programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro store_field($($name:ident: $off:literal = $value:literal;)+) {
        $(
            #[inline(never)]
            fn $name(context: &mut [u8; 80]) -> u64 {
                let r3: u64 = $value;
                store32(context.as_mut_ptr(), $off, r3);
                let r0: u64 = 1;
                bounded(r0, 0, 1)
            }
        )+
    }

    store_field! {
        sock_create_af_inet_set_priority: 20 = 123;
        sock_create_af_inet6_set_priority: 20 = 123;
        sock_create_af_inet_bound_to_iface: 0 = 1;
        sock_create_af_inet6_bound_to_iface: 0 = 1;
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro set_mark($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(context: &mut [u8; 80], uid_gid: u64) -> u64 {
                let r6 = context.as_mut_ptr();
                let mut r0 = uid_gid;
                r0 &= 0xffffffff;
                let mut r3 = r0;
                if r0 == 0 {
                    r3 = 666;
                }
                let r1 = r6;
                store32(r1, 16, r3);
                let r0: u64 = 1;
                bounded(r0, 0, 1)
            }
        )+
    }

    set_mark!(sock_create_af_inet_set_mark, sock_create_af_inet6_set_mark);

    #[rustc_macro_transparency = "semiopaque"]
    macro block($(
        $name:ident: $family:literal, $type:literal, $protocol:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &[u8; 80]) -> u64 {
                let mut r0: u64 = 1;
                'insn9: {
                    let r2 = load16(context.as_ptr(), 4);
                    if r2 != $family {
                        break 'insn9;
                    }
                    let r2 = load16(context.as_ptr(), 8);
                    if r2 != $type {
                        break 'insn9;
                    }
                    let r2 = load16(context.as_ptr(), 12);
                    if r2 != $protocol {
                        break 'insn9;
                    }
                    r0 = 0;
                }
                bounded(r0, 0, 1)
            }
        )+
    }

    block! {
        sock_create_block_af_inet_sock_dgram_ipproto_icmp_socket: 2, 2, 1;
        sock_create_block_af_inet6_sock_dgram_ipproto_icmpv6_socket: 10, 2, 58;
    }

    #[inline(never)]
    fn sock_create_load_w_o_expected_attach_type_compat_mode() -> u64 {
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    holds!(
        sock_create_af_inet_set_priority,
        sock_create_af_inet6_set_priority,
        sock_create_af_inet_set_mark,
        sock_create_af_inet6_set_mark,
        sock_create_af_inet_bound_to_iface,
        sock_create_af_inet6_bound_to_iface,
        sock_create_block_af_inet_sock_dgram_ipproto_icmp_socket,
        sock_create_block_af_inet6_sock_dgram_ipproto_icmpv6_socket,
        sock_create_load_w_o_expected_attach_type_compat_mode,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/sock_post_bind.c:32` to `:277`, the `cgroup/sock` programs of
/// `tests[]` on `struct bpf_sock` (`src_ip4` 24, `src_ip6[3]` 40, `src_port`
/// 44), each loaded by `load_prog` with its `expected_attach_type`
/// (`BPF_CGROUP_INET4_POST_BIND`, `BPF_CGROUP_INET6_POST_BIND` or 0): `r0 = 1;
/// exit` for the four "attach type mismatch" programs and "bind4 allow all",
/// "bind6 allow all"; `r0 = 0; exit` for "bind4 reject all" and "bind6 reject
/// all"; and 4-byte loads of an address and of `src_port`, compared with
/// `__bpf_constant_ntohl(0x00000001)` at `src_ip6[3]` and `0x2001`, or with
/// `__bpf_constant_ntohl(0x7F000001)` at `src_ip4` and `0x1002`, returning 0
/// where both match and 1 otherwise ("bind6 deny specific IP & port", "bind4
/// deny specific IP & port of TCP, and retry", "... of UDP, and retry",
/// "bind6 deny specific IP & port, and retry"), or 1 where both match and 0
/// otherwise ("bind4 allow specific IP & port"). `run_test` fails where
/// `load_prog` answers a negative fd: the kernel loads the thirteen programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro verdict($($name:ident: $r0:literal;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let r0: u64 = $r0;
                bounded(r0, 0, 1)
            }
        )+
    }

    verdict! {
        sock_post_bind_attach_type_mismatch_bind4_vs_bind6: 1;
        sock_post_bind_attach_type_mismatch_bind6_vs_bind4: 1;
        sock_post_bind_attach_type_mismatch_default_vs_bind4: 1;
        sock_post_bind_attach_type_mismatch_bind6_vs_sock_create: 1;
        sock_post_bind_bind4_reject_all: 0;
        sock_post_bind_bind6_reject_all: 0;
        sock_post_bind_bind4_allow_all: 1;
        sock_post_bind_bind6_allow_all: 1;
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro specific($(
        $name:ident: $ip_off:literal == $ip:expr, $port:literal
            => $matched:literal else $other:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &[u8; 80]) -> u64 {
                let r6 = context.as_ptr();
                let r0: u64;
                'insn7: {
                    let r7 = load32(r6, $ip_off);
                    if r7 != u64::from($ip) {
                        r0 = $other;
                        break 'insn7;
                    }
                    let r7 = load32(r6, 44);
                    if r7 != $port {
                        r0 = $other;
                        break 'insn7;
                    }
                    r0 = $matched;
                }
                bounded(r0, 0, 1)
            }
        )+
    }

    specific! {
        sock_post_bind_bind6_deny_specific_ip_port:
            40 == u32::from_be(0x00000001), 0x2001 => 0 else 1;
        sock_post_bind_bind4_allow_specific_ip_port:
            24 == u32::from_be(0x7F000001), 0x1002 => 1 else 0;
        sock_post_bind_bind4_deny_specific_ip_port_of_tcp_and_retry:
            24 == u32::from_be(0x7F000001), 0x1002 => 0 else 1;
        sock_post_bind_bind4_deny_specific_ip_port_of_udp_and_retry:
            24 == u32::from_be(0x7F000001), 0x1002 => 0 else 1;
        sock_post_bind_bind6_deny_specific_ip_port_and_retry:
            40 == u32::from_be(0x00000001), 0x2001 => 0 else 1;
    }

    holds!(
        sock_post_bind_attach_type_mismatch_bind4_vs_bind6,
        sock_post_bind_attach_type_mismatch_bind6_vs_bind4,
        sock_post_bind_attach_type_mismatch_default_vs_bind4,
        sock_post_bind_attach_type_mismatch_bind6_vs_sock_create,
        sock_post_bind_bind4_reject_all,
        sock_post_bind_bind6_reject_all,
        sock_post_bind_bind6_deny_specific_ip_port,
        sock_post_bind_bind4_allow_specific_ip_port,
        sock_post_bind_bind4_deny_specific_ip_port_of_tcp_and_retry,
        sock_post_bind_bind4_deny_specific_ip_port_of_udp_and_retry,
        sock_post_bind_bind6_deny_specific_ip_port_and_retry,
        sock_post_bind_bind4_allow_all,
        sock_post_bind_bind6_allow_all,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/sockopt.c:48` to `:984`, the 41 programs of `tests[]`, loaded
/// by `load_prog` as `cgroup/getsockopt` and `cgroup/setsockopt` programs
/// (`BPF_PROG_TYPE_CGROUP_SOCKOPT` with their `expected_attach_type`, the last
/// two as `BPF_PROG_TYPE_CGROUP_SKB`) on `struct bpf_sockopt` (`level` 24,
/// `optname` 28, `optlen` 32, `retval` 36) and its `optval` buffer.
/// `cg_sockopt_is_valid_access` admits a 4-byte write of `retval` for
/// `getsockopt` alone, of `level` and `optname` for `setsockopt` alone, of
/// `optlen` for both, a 4-byte read of `retval` for `getsockopt` alone, and no
/// write of `optval` or `optval_end`; a load or store through `optval` before
/// its comparison with `optval_end` ends the way a packet access does; and a
/// `cgroup/sockopt` program without `expected_attach_type` ends in
/// `bpf_prog_load_check_attach` before the kernel walks it. The programs:
/// `r0 = 1` or `r0 = 0` and `exit`; a 4-byte load of `level`, `optname` or
/// `optlen` compared with 123, 123 or 64, where it matches storing 0 at
/// `retval` (`getsockopt`) or -1 at `optlen` (`setsockopt`) and returning 1,
/// and returning 0 otherwise; 4-byte stores of 65, -1 or 32 at `optlen` with 0
/// at `retval`, of `SOL_IP` (0) at `level`, of `IP_TOS` (1) at `optname`, of
/// -1, -2 or 65 at `optlen`, each before `r0 = 1`; a byte store of `0xFF`,
/// `0xF0` or `1 << 3` at `optval` where `optval + 1 <= optval_end`, followed by
/// 5 or 0 stored at `retval` or by 1 stored at `optlen`; the byte at `optval`,
/// where `optval + 1 <= optval_end`, compared with 128 ("allow IP_TOS <= 128",
/// "deny IP_TOS > 128"); and the stores, loads and accesses the kernel ends.
/// `.error = DENY_LOAD` for twelve programs (`run_test` answers 0 where their
/// load fails) and a load for the other 29 (`Failed to load BPF program`
/// otherwise, `DENY_ATTACH`, `EPERM_*`, `EFAULT_*` and `EOPNOTSUPP_GETSOCKOPT`
/// arising after the load): the kernel loads 29 programs and ends the load of
/// twelve.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro verdict($($name:ident: $r0:literal;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let r0: u64 = $r0;
                bounded(r0, 0, 1)
            }
        )+
    }

    verdict! {
        sockopt_getsockopt_wrong_expected_attach_type: 1;
        sockopt_getsockopt_bypass_bpf_hook: 1;
        sockopt_getsockopt_return_eperm_from_bpf_hook: 0;
        sockopt_setsockopt_wrong_expected_attach_type: 1;
        sockopt_setsockopt_bypass_bpf_hook: 1;
        sockopt_setsockopt_return_eperm_from_bpf_hook: 0;
        sockopt_can_attach_only_bpf_cgroup_setsockop: 1;
        sockopt_can_attach_only_bpf_cgroup_getsockop: 1;
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro read_field($(
        $name:ident: $off:literal == $value:literal
            => $store:literal = $stored:expr;
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &mut [u8; 40]) -> u64 {
                let r6 = load32(context.as_ptr(), $off);
                let mut r0: u64;
                if r6 != $value {
                    r0 = 0;
                } else {
                    r0 = $stored;
                    store32(context.as_mut_ptr(), $store, r0);
                    r0 = 1;
                }
                bounded(r0, 0, 1)
            }
        )+
    }

    read_field! {
        sockopt_getsockopt_read_ctx_level: 24 == 123 => 36 = 0;
        sockopt_getsockopt_read_ctx_optname: 28 == 123 => 36 = 0;
        sockopt_getsockopt_read_ctx_optlen: 32 == 64 => 36 = 0;
        sockopt_setsockopt_read_ctx_level:
            24 == 123 => 32 = i64::from(-1_i32).cast_unsigned();
        sockopt_setsockopt_read_ctx_optname:
            28 == 123 => 32 = i64::from(-1_i32).cast_unsigned();
        sockopt_setsockopt_read_ctx_optlen:
            32 == 64 => 32 = i64::from(-1_i32).cast_unsigned();
    }

    #[inline(never)]
    fn sockopt_getsockopt_read_ctx_retval(context: &[u8; 40]) -> u64 {
        let _r6 = load32(context.as_ptr(), 36);
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro stores($($name:ident: [$($off:literal = $value:expr),+];)+) {
        $(
            #[inline(never)]
            fn $name(context: &mut [u8; 40]) -> u64 {
                $(
                    let r0: u64 = $value;
                    store32(context.as_mut_ptr(), $off, r0);
                )+
                let r0: u64 = 1;
                bounded(r0, 0, 1)
            }
        )+
    }

    stores! {
        sockopt_getsockopt_deny_bigger_ctx_optlen: [32 = 65, 36 = 0];
        sockopt_getsockopt_deny_negative_ctx_optlen_in_tcp_zerocopy_receive:
            [32 = i64::from(-1_i32).cast_unsigned()];
        sockopt_getsockopt_support_smaller_ctx_optlen: [32 = 32, 36 = 0];
        sockopt_setsockopt_allow_changing_ctx_level: [24 = 0];
        sockopt_setsockopt_allow_changing_ctx_optname: [28 = 1];
        sockopt_setsockopt_ctx_optlen_1_is_ok:
            [32 = i64::from(-1_i32).cast_unsigned()];
        sockopt_setsockopt_deny_ctx_optlen_0_except_1:
            [32 = i64::from(-2_i32).cast_unsigned()];
        sockopt_setsockopt_deny_ctx_optlen_input_optlen: [32 = 65];
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro checked_store($(
        $name:ident: $byte:expr => [$($off:literal = $value:expr),*];
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &mut [u8; 40], optval: &mut [u8]) -> u64 {
                let range = optval.as_mut_ptr_range();
                let mut r6 = range.start;
                let r2 = r6;
                r6 = r6.wrapping_add(1);
                let r7 = range.end;
                if r6 <= r7 {
                    store8(r2, 0, $byte);
                }
                $(
                    let r0: u64 = $value;
                    store32(context.as_mut_ptr(), $off, r0);
                )*
                let r0: u64 = 1;
                bounded(r0, 0, 1)
            }
        )+
    }

    checked_store! {
        sockopt_getsockopt_ignore_page_size_optlen: 0xFF => [36 = 5];
        sockopt_getsockopt_rewrite_value: 0xF0 => [36 = 0];
        sockopt_setsockopt_ignore_page_size_optlen: 0xF0 => [];
        sockopt_setsockopt_allow_changing_ctx_optlen_within_bounds:
            1 << 3 => [32 = 1];
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro ip_tos($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(optval: &[u8]) -> u64 {
                let range = optval.as_ptr_range();
                let r6 = range.start;
                let mut r7 = r6;
                r7 = r7.wrapping_add(1);
                let r8 = range.end;
                let r0: u64;
                'insn10: {
                    'insn9: {
                        if r7 > r8 {
                            break 'insn9;
                        }
                        let r9 = load8(r6, 0);
                        if r9 > 128 {
                            break 'insn9;
                        }
                        r0 = 1;
                        break 'insn10;
                    }
                    r0 = 0;
                }
                bounded(r0, 0, 1)
            }
        )+
    }

    ip_tos!(
        sockopt_setsockopt_allow_ip_tos_128,
        sockopt_setsockopt_deny_ip_tos_128,
    );

    #[inline(never)]
    fn sockopt_getsockopt_no_optval_bounds_check_deny_loading(
        optval: &mut [u8],
    ) -> u64 {
        let r6 = optval.as_mut_ptr();
        let r0: u64 = 0x80;
        store32(r6, 0, r0);
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sockopt_setsockopt_no_optval_bounds_check_deny_loading(
        optval: &[u8],
    ) -> u64 {
        let r6 = optval.as_ptr();
        let _r0 = load32(r6, 0);
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro attach_ended($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                ended()
            }
        )+
    }

    attach_ended!(
        sockopt_getsockopt_no_expected_attach_type,
        sockopt_setsockopt_no_expected_attach_type,
        sockopt_setsockopt_deny_read_ctx_retval,
    );

    #[rustc_macro_transparency = "semiopaque"]
    macro store_ended($($name:ident: $r0:literal;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let _r0: u64 = $r0;
                ended()
            }
        )+
    }

    store_ended! {
        sockopt_getsockopt_deny_writing_to_ctx_level: 1;
        sockopt_getsockopt_deny_writing_to_ctx_optname: 1;
        sockopt_getsockopt_deny_writing_to_ctx_optval: 1;
        sockopt_getsockopt_deny_writing_to_ctx_optval_end: 1;
        sockopt_setsockopt_deny_write_ctx_retval: 0;
        sockopt_setsockopt_deny_writing_to_ctx_optval: 1;
        sockopt_setsockopt_deny_writing_to_ctx_optval_end: 1;
    }

    holds!(
        sockopt_getsockopt_wrong_expected_attach_type,
        sockopt_getsockopt_bypass_bpf_hook,
        sockopt_getsockopt_return_eperm_from_bpf_hook,
        sockopt_getsockopt_read_ctx_level,
        sockopt_getsockopt_read_ctx_optname,
        sockopt_getsockopt_read_ctx_retval,
        sockopt_getsockopt_read_ctx_optlen,
        sockopt_getsockopt_deny_bigger_ctx_optlen,
        sockopt_getsockopt_deny_negative_ctx_optlen_in_tcp_zerocopy_receive,
        sockopt_getsockopt_ignore_page_size_optlen,
        sockopt_getsockopt_support_smaller_ctx_optlen,
        sockopt_getsockopt_rewrite_value,
        sockopt_setsockopt_wrong_expected_attach_type,
        sockopt_setsockopt_bypass_bpf_hook,
        sockopt_setsockopt_return_eperm_from_bpf_hook,
        sockopt_setsockopt_read_ctx_level,
        sockopt_setsockopt_allow_changing_ctx_level,
        sockopt_setsockopt_read_ctx_optname,
        sockopt_setsockopt_allow_changing_ctx_optname,
        sockopt_setsockopt_read_ctx_optlen,
        sockopt_setsockopt_ctx_optlen_1_is_ok,
        sockopt_setsockopt_deny_ctx_optlen_0_except_1,
        sockopt_setsockopt_deny_ctx_optlen_input_optlen,
        sockopt_setsockopt_ignore_page_size_optlen,
        sockopt_setsockopt_allow_changing_ctx_optlen_within_bounds,
        sockopt_setsockopt_allow_ip_tos_128,
        sockopt_setsockopt_deny_ip_tos_128,
        sockopt_can_attach_only_bpf_cgroup_setsockop,
        sockopt_can_attach_only_bpf_cgroup_getsockop,
        => [LinuxSafe, XDP]
    );
    breaks!(
        sockopt_getsockopt_no_expected_attach_type,
        sockopt_getsockopt_no_optval_bounds_check_deny_loading,
        sockopt_getsockopt_deny_writing_to_ctx_level,
        sockopt_getsockopt_deny_writing_to_ctx_optname,
        sockopt_getsockopt_deny_writing_to_ctx_optval,
        sockopt_getsockopt_deny_writing_to_ctx_optval_end,
        sockopt_setsockopt_no_expected_attach_type,
        sockopt_setsockopt_no_optval_bounds_check_deny_loading,
        sockopt_setsockopt_deny_write_ctx_retval,
        sockopt_setsockopt_deny_read_ctx_retval,
        sockopt_setsockopt_deny_writing_to_ctx_optval,
        sockopt_setsockopt_deny_writing_to_ctx_optval_end,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/test_sysctl.c:35` to `:212`, the `cgroup/sysctl` programs of
/// `tests[]` on the context fields of `struct bpf_sysctl` (`write` 0,
/// `file_pos` 4), each loaded by `load_sysctl_prog_insns` as
/// `BPF_PROG_TYPE_CGROUP_SYSCTL`: `r0 = 1; exit` ("sysctl wrong
/// attach_type", "sysctl:read allow all") and `r0 = 0; exit` ("sysctl:read
/// deny all"); a 4-byte load of `write` compared with 1, returning 0 where it
/// matches and 1 otherwise ("ctx:write sysctl:read read ok", "ctx:write
/// sysctl:write read ok"); a 2-byte load of `write`, `& 1`, subtracted from
/// `r0 = 1` ("ctx:write sysctl:write read ok narrow"); `r0 = 0` stored at
/// `write` ("ctx:write sysctl:read write reject", `invalid bpf_context
/// access off=0 size=4`, `sysctl_is_valid_access` admitting reads alone of
/// `write`); a 4-byte load of `file_pos` compared with 3 and a 1-byte load
/// compared with 4, returning 1 where it matches and 0 otherwise
/// ("ctx:file_pos sysctl:read read ok", "ctx:file_pos sysctl:read read ok
/// narrow"); and `r0 = 2` stored at `file_pos` ("ctx:file_pos sysctl:read
/// write ok"). The kernel bounds the exit of a `cgroup/sysctl` program to
/// `[0, 1]`. `.result = LOAD_REJECT` for "ctx:write sysctl:read write
/// reject", and `ATTACH_REJECT`, `SUCCESS` or `OP_EPERM` for the other nine,
/// each arising after the load (`run_test_case` fails where
/// `load_sysctl_prog` answers a negative fd for any result other than
/// `LOAD_REJECT`): the kernel loads nine programs and ends the load of one.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro verdict($($name:ident: $r0:literal;)+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let r0: u64 = $r0;
                bounded(r0, 0, 1)
            }
        )+
    }

    verdict! {
        sysctl_sysctl_wrong_attach_type: 1;
        sysctl_sysctl_read_allow_all: 1;
        sysctl_sysctl_read_deny_all: 0;
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro write_read($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(context: &[u8; 8]) -> u64 {
                let r1 = context.as_ptr();
                let r7 = load32(r1, 0);
                let r0: u64;
                'insn5: {
                    'insn4: {
                        if r7 != 1 {
                            break 'insn4;
                        }
                        r0 = 0;
                        break 'insn5;
                    }
                    r0 = 1;
                }
                bounded(r0, 0, 1)
            }
        )+
    }

    write_read!(
        sysctl_ctx_write_sysctl_read_read_ok,
        sysctl_ctx_write_sysctl_write_read_ok,
    );

    #[inline(never)]
    fn sysctl_ctx_write_sysctl_write_read_ok_narrow(context: &[u8; 8]) -> u64 {
        let r1 = context.as_ptr();
        let mut r7 = load16(r1, 0);
        r7 &= 1;
        let mut r0: u64 = 1;
        r0 = r0.wrapping_sub(r7);
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_ctx_write_sysctl_read_write_reject() -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn sysctl_ctx_file_pos_sysctl_read_read_ok(context: &[u8; 8]) -> u64 {
        let r1 = context.as_ptr();
        let r7 = load32(r1, 4);
        let r0: u64;
        'insn5: {
            'insn4: {
                if r7 != 3 {
                    break 'insn4;
                }
                r0 = 1;
                break 'insn5;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_ctx_file_pos_sysctl_read_read_ok_narrow(
        context: &[u8; 8],
    ) -> u64 {
        let r1 = context.as_ptr();
        let r7 = load8(r1, 4);
        let r0: u64;
        'insn5: {
            'insn4: {
                if r7 != 4 {
                    break 'insn4;
                }
                r0 = 1;
                break 'insn5;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_ctx_file_pos_sysctl_read_write_ok(context: &mut [u8; 8]) -> u64 {
        let r1 = context.as_mut_ptr();
        let r0: u64 = 2;
        store32(r1, 4, r0);
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    holds!(
        sysctl_sysctl_wrong_attach_type,
        sysctl_sysctl_read_allow_all,
        sysctl_sysctl_read_deny_all,
        sysctl_ctx_write_sysctl_read_read_ok,
        sysctl_ctx_write_sysctl_write_read_ok,
        sysctl_ctx_write_sysctl_write_read_ok_narrow,
        sysctl_ctx_file_pos_sysctl_read_read_ok,
        sysctl_ctx_file_pos_sysctl_read_read_ok_narrow,
        sysctl_ctx_file_pos_sysctl_read_write_ok,
        => [LinuxSafe, XDP]
    );
    breaks!(
        sysctl_ctx_write_sysctl_read_write_reject,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/test_sysctl.c:213` to `:442`, the `cgroup/sysctl` programs of
/// `tests[]` that hand a frame buffer to `bpf_sysctl_get_name(ctx, buf,
/// buf_len, flags)` and compare the bytes it writes: `r10 - 8` zeroed, 8
/// bytes and `BPF_F_SYSCTL_BASE_NAME`, the answer compared with
/// `sizeof("tcp_mem") - 1` (7) and the word with
/// `bpf_be64_to_cpu(0x7463705f6d656d00ULL)` ("sysctl_get_name
/// sysctl_value:base ok"); 7 bytes, `-E2BIG` and `0x7463705f6d650000ULL`
/// ("sysctl_get_name sysctl_value:base E2BIG truncated"); `r10 - 24` zeroed,
/// 17 bytes and the flags 0, the answer compared with 16 and the three words
/// with `0x6e65742f69707634ULL`, `0x2f7463705f6d656dULL` and `0x0ULL`
/// ("sysctl_get_name sysctl:full ok"); `r10 - 16` zeroed, 16 bytes, `-E2BIG`,
/// `0x6e65742f69707634ULL` and `0x2f7463705f6d6500ULL` ("sysctl_get_name
/// sysctl:full E2BIG truncated"); and `r10 - 8` zeroed, 7 bytes, the flags 0,
/// `-E2BIG` and `0x6e65742f69700000ULL` ("sysctl_get_name sysctl:full E2BIG
/// truncated small"). Each returns 1 where every comparison matches and 0
/// otherwise. `bpf_be64_to_cpu` reads as `u64::from_be`, and `E2BIG` stands
/// for 7. `.result = SUCCESS` for the five: the kernel loads the five
/// programs.
const _: () = {
    const BPF_F_SYSCTL_BASE_NAME: u64 = 1 << 0;
    const E2BIG: i32 = 7;

    #[rustc_macro_transparency = "semiopaque"]
    macro name_word($(
        $name:ident: $len:literal, $flags:expr => $ret:expr, $word:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &[u8; 8]) -> u64 {
                let r1 = context.as_ptr();
                let mut frame = MaybeUninit::<[u8; 8]>::uninit();
                let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
                let r7 = r10.wrapping_offset(-8);
                let r0: u64 = 0;
                store64(r7, 0, r0);
                let r2 = r7;
                let r3: u64 = $len;
                let r4: u64 = $flags;
                let mut r0 =
                    bpf_sysctl_get_name(r1, r2, r3, r4).cast_unsigned();
                'insn16: {
                    'insn15: {
                        if r0 != $ret {
                            break 'insn15;
                        }
                        let r8 = u64::from_be($word);
                        let r9 = load64(r7, 0);
                        if r8 != r9 {
                            break 'insn15;
                        }
                        r0 = 1;
                        break 'insn16;
                    }
                    r0 = 0;
                }
                bounded(r0, 0, 1)
            }
        )+
    }

    name_word! {
        sysctl_sysctl_get_name_sysctl_value_base_ok:
            8, BPF_F_SYSCTL_BASE_NAME => 7, 0x7463705f6d656d00;
        sysctl_sysctl_get_name_sysctl_value_base_e2big_truncated:
            7, BPF_F_SYSCTL_BASE_NAME
                => i64::from(-E2BIG).cast_unsigned(), 0x7463705f6d650000;
        sysctl_sysctl_get_name_sysctl_full_e2big_truncated_small:
            7, 0 => i64::from(-E2BIG).cast_unsigned(), 0x6e65742f69700000;
    }

    #[inline(never)]
    fn sysctl_sysctl_get_name_sysctl_full_ok(context: &[u8; 8]) -> u64 {
        let r1 = context.as_ptr();
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let r7 = r10.wrapping_offset(-24);
        let r0: u64 = 0;
        store64(r7, 0, r0);
        store64(r7, 8, r0);
        store64(r7, 16, r0);
        let r2 = r7;
        let r3: u64 = 17;
        let r4: u64 = 0;
        let mut r0 = bpf_sysctl_get_name(r1, r2, r3, r4).cast_unsigned();
        'insn26: {
            'insn25: {
                if r0 != 16 {
                    break 'insn25;
                }
                let r8 = u64::from_be(0x6e65742f69707634);
                let r9 = load64(r7, 0);
                if r8 != r9 {
                    break 'insn25;
                }
                let r8 = u64::from_be(0x2f7463705f6d656d);
                let r9 = load64(r7, 8);
                if r8 != r9 {
                    break 'insn25;
                }
                let r8: u64 = 0x0;
                let r9 = load64(r7, 16);
                if r8 != r9 {
                    break 'insn25;
                }
                r0 = 1;
                break 'insn26;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_sysctl_get_name_sysctl_full_e2big_truncated(
        context: &[u8; 8],
    ) -> u64 {
        let r1 = context.as_ptr();
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let r7 = r10.wrapping_offset(-16);
        let r0: u64 = 0;
        store64(r7, 0, r0);
        store64(r7, 8, r0);
        let r2 = r7;
        let r3: u64 = 16;
        let r4: u64 = 0;
        let mut r0 = bpf_sysctl_get_name(r1, r2, r3, r4).cast_unsigned();
        'insn21: {
            'insn20: {
                if r0 != i64::from(-E2BIG).cast_unsigned() {
                    break 'insn20;
                }
                let r8 = u64::from_be(0x6e65742f69707634);
                let r9 = load64(r7, 0);
                if r8 != r9 {
                    break 'insn20;
                }
                let r8 = u64::from_be(0x2f7463705f6d6500);
                let r9 = load64(r7, 8);
                if r8 != r9 {
                    break 'insn20;
                }
                r0 = 1;
                break 'insn21;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1)
    }

    holds!(
        sysctl_sysctl_get_name_sysctl_value_base_ok,
        sysctl_sysctl_get_name_sysctl_value_base_e2big_truncated,
        sysctl_sysctl_get_name_sysctl_full_ok,
        sysctl_sysctl_get_name_sysctl_full_e2big_truncated,
        sysctl_sysctl_get_name_sysctl_full_e2big_truncated_small,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/test_sysctl.c:443` to `:857`, the `cgroup/sysctl` programs of
/// `tests[]` that hand a frame buffer to `bpf_sysctl_get_current_value`,
/// `bpf_sysctl_get_new_value` and `bpf_sysctl_set_new_value`: the current
/// value into `r10 - 8` over 8 bytes, the answer compared with 6 and the word
/// with `bpf_be64_to_cpu(0x4c696e75780a0000ULL)` ("sysctl_get_current_value
/// sysctl:read ok, gt"); over 7 bytes past a byte store of 0 at `r10 - 1`
/// ("... ok, eq"); over 6 bytes past a 2-byte store of 0 at `r10 - 2`, the
/// answer compared with `-E2BIG` and the word with `0x4c696e7578000000ULL`
/// ("... sysctl:read E2BIG truncated"), each returning 1 where both match and
/// 0 otherwise; over 8 unwritten bytes, `-EINVAL` and the word 0, returning 0
/// where both match and 1 otherwise ("... sysctl:read EINVAL"); over 8
/// unwritten bytes, the answer 4 and the word the loader writes at
/// `fixup_value_insn = 6`, returning 0 where both match ("... sysctl:write
/// ok"); the new value into `r10 - 8` zeroed over 8 bytes, returning 1 where
/// the answer is `-EINVAL` ("sysctl_get_new_value sysctl:read EINVAL"); into
/// 4 unwritten bytes, the answer 3 and the 4-byte word
/// `bpf_ntohl(0x36303600)` ("... sysctl:write ok"); into 24 unwritten bytes
/// at `r10 - 24`, the answer 23 and the words `0x3330303030303020ULL`,
/// `0x3430303030303020ULL` and `0x3630303030303000ULL` ("... sysctl:write ok
/// long"); into 3 bytes past a byte store of 0 at `r10 - 5`, `-E2BIG` and the
/// 4-byte word `bpf_ntohl(0x36300000)` ("... sysctl:write E2BIG"), each
/// returning 0 where all match and 1 otherwise; and 3 bytes of `r10 - 8`,
/// written in full with `bpf_ntohl(0x36303000)`, handed to
/// `bpf_sysctl_set_new_value`, returning 1 where the answer is `-EINVAL`
/// ("sysctl_set_new_value sysctl:read EINVAL"), and written with the 8 bytes
/// the loader writes at `fixup_value_insn = 2`, returning 1 where the answer
/// is 0 ("... sysctl:write ok"), 0 otherwise. `bpf_ntohl` reads as
/// `u32::from_be` and `bpf_be64_to_cpu` as `u64::from_be`; `E2BIG` stands
/// for 7 and `EINVAL` for 22. `.result = SUCCESS` or `OP_EPERM` for the
/// eleven, `OP_EPERM` arising at the access past the load: the kernel loads
/// the eleven programs.
const _: () = {
    const E2BIG: i32 = 7;
    const EINVAL: i32 = 22;

    #[rustc_macro_transparency = "semiopaque"]
    macro current_word($(
        $name:ident: [$($store:ident($off:literal);)?] $len:literal
            => $ret:expr, $word:literal; $deny:lifetime, $exit:lifetime;
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &[u8; 8]) -> u64 {
                let r1 = context.as_ptr();
                let mut frame = MaybeUninit::<[u8; 8]>::uninit();
                let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
                let r7 = r10.wrapping_offset(-8);
                $(
                    let r0: u64 = 0;
                    $store(r7, $off, r0);
                )?
                let r2 = r7;
                let r3: u64 = $len;
                let mut r0 =
                    bpf_sysctl_get_current_value(r1, r2, r3).cast_unsigned();
                $exit: {
                    $deny: {
                        if r0 != $ret {
                            break $deny;
                        }
                        let r8 = u64::from_be($word);
                        let r9 = load64(r7, 0);
                        if r8 != r9 {
                            break $deny;
                        }
                        r0 = 1;
                        break $exit;
                    }
                    r0 = 0;
                }
                bounded(r0, 0, 1)
            }
        )+
    }

    current_word! {
        sysctl_sysctl_get_current_value_sysctl_read_ok_gt:
            [] 8 => 6, 0x4c696e75780a0000; 'insn12, 'insn13;
        sysctl_sysctl_get_current_value_sysctl_read_ok_eq:
            [store8(7);] 7 => 6, 0x4c696e75780a0000; 'insn14, 'insn15;
        sysctl_sysctl_get_current_value_sysctl_read_e2big_truncated:
            [store16(6);] 6
                => i64::from(-E2BIG).cast_unsigned(), 0x4c696e7578000000;
                'insn14, 'insn15;
    }

    #[inline(never)]
    fn sysctl_sysctl_get_current_value_sysctl_read_einval(
        context: &[u8; 8],
    ) -> u64 {
        let r1 = context.as_ptr();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r2 = r7;
        let r3: u64 = 8;
        let mut r0 = bpf_sysctl_get_current_value(r1, r2, r3).cast_unsigned();
        'insn11: {
            'insn10: {
                if r0 != i64::from(-EINVAL).cast_unsigned() {
                    break 'insn10;
                }
                let r9 = load64(r7, 0);
                if r9 != 0 {
                    break 'insn10;
                }
                r0 = 0;
                break 'insn11;
            }
            r0 = 1;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_sysctl_get_current_value_sysctl_write_ok(
        context: &[u8; 8],
        fixup_value: u64,
    ) -> u64 {
        let r1 = context.as_ptr();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r2 = r7;
        let r3: u64 = 8;
        let mut r0 = bpf_sysctl_get_current_value(r1, r2, r3).cast_unsigned();
        'insn13: {
            'insn12: {
                if r0 != 4 {
                    break 'insn12;
                }
                let r8 = fixup_value;
                let r9 = load64(r7, 0);
                if r8 != r9 {
                    break 'insn12;
                }
                r0 = 0;
                break 'insn13;
            }
            r0 = 1;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_sysctl_get_new_value_sysctl_read_einval(
        context: &[u8; 8],
    ) -> u64 {
        let r1 = context.as_ptr();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r0: u64 = 0;
        store64(r7, 0, r0);
        let r2 = r7;
        let r3: u64 = 8;
        let mut r0 = bpf_sysctl_get_new_value(r1, r2, r3).cast_unsigned();
        'insn11: {
            'insn10: {
                if r0 != i64::from(-EINVAL).cast_unsigned() {
                    break 'insn10;
                }
                r0 = 1;
                break 'insn11;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_sysctl_get_new_value_sysctl_write_ok(context: &[u8; 8]) -> u64 {
        let r1 = context.as_ptr();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r2 = r7;
        let r3: u64 = 4;
        let mut r0 = bpf_sysctl_get_new_value(r1, r2, r3).cast_unsigned();
        'insn11: {
            'insn10: {
                if r0 != 3 {
                    break 'insn10;
                }
                let r9 = load32(r7, 0);
                if r9
                    != i64::from(u32::from_be(0x36303600).cast_signed())
                        .cast_unsigned()
                {
                    break 'insn10;
                }
                r0 = 0;
                break 'insn11;
            }
            r0 = 1;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_sysctl_get_new_value_sysctl_write_ok_long(
        context: &[u8; 8],
    ) -> u64 {
        let r1 = context.as_ptr();
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let r7 = r10.wrapping_offset(-24);
        let r2 = r7;
        let r3: u64 = 24;
        let mut r0 = bpf_sysctl_get_new_value(r1, r2, r3).cast_unsigned();
        'insn21: {
            'insn20: {
                if r0 != 23 {
                    break 'insn20;
                }
                let r8 = u64::from_be(0x3330303030303020);
                let r9 = load64(r7, 0);
                if r8 != r9 {
                    break 'insn20;
                }
                let r8 = u64::from_be(0x3430303030303020);
                let r9 = load64(r7, 8);
                if r8 != r9 {
                    break 'insn20;
                }
                let r8 = u64::from_be(0x3630303030303000);
                let r9 = load64(r7, 16);
                if r8 != r9 {
                    break 'insn20;
                }
                r0 = 0;
                break 'insn21;
            }
            r0 = 1;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_sysctl_get_new_value_sysctl_write_e2big(
        context: &[u8; 8],
    ) -> u64 {
        let r1 = context.as_ptr();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r0: u64 = 0;
        store8(r7, 3, r0);
        let r2 = r7;
        let r3: u64 = 3;
        let mut r0 = bpf_sysctl_get_new_value(r1, r2, r3).cast_unsigned();
        'insn13: {
            'insn12: {
                if r0 != i64::from(-E2BIG).cast_unsigned() {
                    break 'insn12;
                }
                let r9 = load32(r7, 0);
                if r9
                    != i64::from(u32::from_be(0x36300000).cast_signed())
                        .cast_unsigned()
                {
                    break 'insn12;
                }
                r0 = 0;
                break 'insn13;
            }
            r0 = 1;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_sysctl_set_new_value_sysctl_read_einval(
        context: &[u8; 8],
    ) -> u64 {
        let r1 = context.as_ptr();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r0 =
            i64::from(u32::from_be(0x36303000).cast_signed()).cast_unsigned();
        store64(r7, 0, r0);
        let r2 = r7;
        let r3: u64 = 3;
        let mut r0 = bpf_sysctl_set_new_value(r1, r2, r3).cast_unsigned();
        'insn11: {
            'insn10: {
                if r0 != i64::from(-EINVAL).cast_unsigned() {
                    break 'insn10;
                }
                r0 = 1;
                break 'insn11;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_sysctl_set_new_value_sysctl_write_ok(
        context: &[u8; 8],
        fixup_value: u64,
    ) -> u64 {
        let r1 = context.as_ptr();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r0 = fixup_value;
        store64(r7, 0, r0);
        let r2 = r7;
        let r3: u64 = 3;
        let mut r0 = bpf_sysctl_set_new_value(r1, r2, r3).cast_unsigned();
        'insn12: {
            'insn11: {
                if r0 != 0 {
                    break 'insn11;
                }
                r0 = 1;
                break 'insn12;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1)
    }

    holds!(
        sysctl_sysctl_get_current_value_sysctl_read_ok_gt,
        sysctl_sysctl_get_current_value_sysctl_read_ok_eq,
        sysctl_sysctl_get_current_value_sysctl_read_e2big_truncated,
        sysctl_sysctl_get_current_value_sysctl_read_einval,
        sysctl_sysctl_get_current_value_sysctl_write_ok,
        sysctl_sysctl_get_new_value_sysctl_read_einval,
        sysctl_sysctl_get_new_value_sysctl_write_ok,
        sysctl_sysctl_get_new_value_sysctl_write_ok_long,
        sysctl_sysctl_get_new_value_sysctl_write_e2big,
        sysctl_sysctl_set_new_value_sysctl_read_einval,
        sysctl_sysctl_set_new_value_sysctl_write_ok,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/test_sysctl.c:858` to `:1359`, the `cgroup/sysctl` programs of
/// `tests[]` that parse a frame buffer through `bpf_strtoul` and `bpf_strtol`
/// into `unsigned long *res` at the 8 bytes below it, `res` written with the
/// buffer word before the call: the 4 bytes of `bpf_ntohl(0x36303000)`
/// stored as a word at `r10 - 8`, `buf_len` 4 and the flags 0, the answer
/// compared with 3 and `res` with 600 ("bpf_strtoul one number string"); the
/// 8 bytes of `bpf_be64_to_cpu(0x3630302036303200ULL)`, `buf_len` 8, then a
/// second call at `r10 - 8 + 3` over `8 - 3` bytes into `r10 - 16`, compared
/// with 4 and 602 ("bpf_strtoul multi number string"); `buf_len` 0
/// ("bpf_strtoul buf_len = 0, reject", `R2 invalid zero-sized read: u64=[0,0]`,
/// the kernel taking `buf_len` as `ARG_CONST_SIZE`); `bpf_ntohl(0x30373700)`
/// stored as a word with the flags 8, compared with 3 and 63 ("bpf_strtoul
/// supported base, ok"); `bpf_ntohl(0x36303000)`, `bpf_ntohl(0x0d0c0a09)` and
/// `bpf_ntohl(0x0a2d3600)` stored as 8 bytes with the flags 3, 0 and 0, the
/// answer compared with `-EINVAL` ("bpf_strtoul unsupported base, EINVAL",
/// "bpf_strtoul buf with spaces only, EINVAL", "bpf_strtoul negative number,
/// EINVAL"); `bpf_strtol` on `bpf_ntohl(0x0a2d3600)` stored as a word with
/// the flags 10, compared with 3 and -6 ("bpf_strtol negative number, ok"),
/// and on `bpf_ntohl(0x30786665)` with the flags 0, compared with 4 and 254
/// ("bpf_strtol hex number, ok"); and `bpf_strtol` on the 19 digits of
/// `9223372036854775807` and `9223372036854775808` written as three words at
/// `r10 - 24` (`0x3932323333373230ULL`, `0x3336383534373735ULL`, then
/// `0x3830370000000000ULL` or `0x3830380000000000ULL`), `buf_len` 19, `res`
/// at `r10 - 32`, compared with 19 and `0x7fffffffffffffffULL` ("bpf_strtol
/// max long") or with `-ERANGE` ("bpf_strtol overflow, ERANGE"). Each returns
/// 1 where every comparison matches and 0 otherwise. `bpf_ntohl` reads as
/// `u32::from_be`, `bpf_be64_to_cpu` as `u64::from_be`, `EINVAL` stands for
/// 22 and `ERANGE` for 34. `.result = LOAD_REJECT` for "bpf_strtoul buf_len =
/// 0, reject" and `SUCCESS` for the other ten: the kernel loads ten programs
/// and ends the load of one.
const _: () = {
    const EINVAL: i32 = 22;
    const ERANGE: i32 = 34;

    #[rustc_macro_transparency = "semiopaque"]
    macro parsed($(
        $name:ident: $store:ident($word:literal), $len:literal, $flags:literal,
            $helper:ident => $ret:literal, $res:expr;
    )+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let mut frame = MaybeUninit::<[u8; 16]>::uninit();
                let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
                let mut r7 = r10.wrapping_offset(-8);
                let r0 = i64::from(u32::from_be($word).cast_signed())
                    .cast_unsigned();
                $store(r7, 0, r0);
                let r1 = r7;
                let r2: u64 = $len;
                let r3: u64 = $flags;
                r7 = r7.wrapping_offset(-8);
                store64(r7, 0, r0);
                let r4 = r7;
                let mut r0 = $helper(r1, r2, r3, r4.cast()).cast_unsigned();
                'insn17: {
                    'insn16: {
                        if r0 != $ret {
                            break 'insn16;
                        }
                        let r9 = load64(r7, 0);
                        if r9 != $res {
                            break 'insn16;
                        }
                        r0 = 1;
                        break 'insn17;
                    }
                    r0 = 0;
                }
                bounded(r0, 0, 1)
            }
        )+
    }

    parsed! {
        sysctl_bpf_strtoul_one_number_string:
            store32(0x36303000), 4, 0, bpf_strtoul => 3, 600;
        sysctl_bpf_strtoul_supported_base_ok:
            store32(0x30373700), 4, 8, bpf_strtoul => 3, 63;
        sysctl_bpf_strtol_negative_number_ok:
            store32(0x0a2d3600), 4, 10, bpf_strtol
                => 3, i64::from(-6_i32).cast_unsigned();
        sysctl_bpf_strtol_hex_number_ok:
            store32(0x30786665), 4, 0, bpf_strtol => 4, 254;
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro einval($(
        $name:ident: $word:literal, $flags:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                let mut frame = MaybeUninit::<[u8; 16]>::uninit();
                let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
                let mut r7 = r10.wrapping_offset(-8);
                let r0 = i64::from(u32::from_be($word).cast_signed())
                    .cast_unsigned();
                store64(r7, 0, r0);
                let r1 = r7;
                let r2: u64 = 4;
                let r3: u64 = $flags;
                r7 = r7.wrapping_offset(-8);
                store64(r7, 0, r0);
                let r4 = r7;
                let mut r0 = bpf_strtoul(r1, r2, r3, r4.cast()).cast_unsigned();
                'insn15: {
                    'insn14: {
                        if r0 != i64::from(-EINVAL).cast_unsigned() {
                            break 'insn14;
                        }
                        r0 = 1;
                        break 'insn15;
                    }
                    r0 = 0;
                }
                bounded(r0, 0, 1)
            }
        )+
    }

    einval! {
        sysctl_bpf_strtoul_unsupported_base_einval: 0x36303000, 3;
        sysctl_bpf_strtoul_buf_with_spaces_only_einval: 0x0d0c0a09, 0;
        sysctl_bpf_strtoul_negative_number_einval: 0x0a2d3600, 0;
    }

    #[inline(never)]
    fn sysctl_bpf_strtoul_multi_number_string() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = r10.wrapping_offset(-8);
        let r0 = u64::from_be(0x3630302036303200);
        store64(r7, 0, r0);
        let r1 = r7;
        let r2: u64 = 8;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        store64(r7, 0, r0);
        let r4 = r7;
        let mut r0 = bpf_strtoul(r1, r2, r3, r4.cast()).cast_unsigned();
        'insn32: {
            'insn31: {
                if r0 != 3 {
                    break 'insn31;
                }
                let r9 = load64(r7, 0);
                if r9 != 600 {
                    break 'insn31;
                }
                r7 = r10.wrapping_offset(-8);
                r7 = r7.wrapping_add(offset(r0));
                let r1 = r7;
                let mut r2: u64 = 8;
                r2 = r2.wrapping_sub(r0);
                let r3: u64 = 0;
                r7 = r10.wrapping_offset(-16);
                let r4 = r7;
                r0 = bpf_strtoul(r1, r2, r3, r4.cast()).cast_unsigned();
                if r0 != 4 {
                    break 'insn31;
                }
                let r9 = load64(r7, 0);
                if r9 != 602 {
                    break 'insn31;
                }
                r0 = 1;
                break 'insn32;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_bpf_strtoul_buf_len_0_reject() -> u64 {
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let mut r7 = r10.wrapping_offset(-8);
        let r0 =
            i64::from(u32::from_be(0x36303000).cast_signed()).cast_unsigned();
        store64(r7, 0, r0);
        let r1 = r7;
        let r2: u64 = 0;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        store64(r7, 0, r0);
        let r4 = r7;
        bpf_strtoul(r1, r2, r3, r4.cast());
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_bpf_strtol_max_long() -> u64 {
        let mut frame = MaybeUninit::<[u8; 32]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(32);
        let mut r7 = r10.wrapping_offset(-24);
        let r0 = u64::from_be(0x3932323333373230);
        store64(r7, 0, r0);
        let r0 = u64::from_be(0x3336383534373735);
        store64(r7, 8, r0);
        let r0 = u64::from_be(0x3830370000000000);
        store64(r7, 16, r0);
        let r1 = r7;
        let r2: u64 = 19;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        store64(r7, 0, r0);
        let r4 = r7;
        let mut r0 = bpf_strtol(r1, r2, r3, r4.cast()).cast_unsigned();
        'insn26: {
            'insn25: {
                if r0 != 19 {
                    break 'insn25;
                }
                let r8: u64 = 0x7fffffffffffffff;
                let r9 = load64(r7, 0);
                if r8 != r9 {
                    break 'insn25;
                }
                r0 = 1;
                break 'insn26;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_bpf_strtol_overflow_erange() -> u64 {
        let mut frame = MaybeUninit::<[u8; 32]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(32);
        let mut r7 = r10.wrapping_offset(-24);
        let r0 = u64::from_be(0x3932323333373230);
        store64(r7, 0, r0);
        let r0 = u64::from_be(0x3336383534373735);
        store64(r7, 8, r0);
        let r0 = u64::from_be(0x3830380000000000);
        store64(r7, 16, r0);
        let r1 = r7;
        let r2: u64 = 19;
        let r3: u64 = 0;
        r7 = r7.wrapping_offset(-8);
        store64(r7, 0, r0);
        let r4 = r7;
        let mut r0 = bpf_strtol(r1, r2, r3, r4.cast()).cast_unsigned();
        'insn22: {
            'insn21: {
                if r0 != i64::from(-ERANGE).cast_unsigned() {
                    break 'insn21;
                }
                r0 = 1;
                break 'insn22;
            }
            r0 = 0;
        }
        bounded(r0, 0, 1)
    }

    holds!(
        sysctl_bpf_strtoul_one_number_string,
        sysctl_bpf_strtoul_multi_number_string,
        sysctl_bpf_strtoul_supported_base_ok,
        sysctl_bpf_strtoul_unsupported_base_einval,
        sysctl_bpf_strtoul_buf_with_spaces_only_einval,
        sysctl_bpf_strtoul_negative_number_einval,
        sysctl_bpf_strtol_negative_number_ok,
        sysctl_bpf_strtol_hex_number_ok,
        sysctl_bpf_strtol_max_long,
        sysctl_bpf_strtol_overflow_erange,
        => [LinuxSafe, XDP]
    );
    breaks!(
        sysctl_bpf_strtoul_buf_len_0_reject,
        => [LinuxSafe, XDP]
    );
};

/// `prog_tests/test_sysctl.c:1360` to `:1384`, "C prog: deny all writes",
/// "C prog: deny access by name" and "C prog: read tcp_mem": three loads of
/// `progs/test_sysctl_prog.c` by `bpf_prog_test_load` as
/// `BPF_PROG_TYPE_CGROUP_SYSCTL`, each loading its one program
/// `sysctl_tcp_mem` (`SEC("cgroup/sysctl")`, `:41` to `:69`): 0 where
/// `ctx->write` holds a write; 0 where `is_tcp_mem` (`:21` to `:38`, a
/// `__always_inline` function) finds the name `bpf_sysctl_get_name` writes
/// into the zeroed 17 bytes of `char name[sizeof(tcp_mem_name)]` other than
/// the `.rodata` string `tcp_mem_name` ("net/ipv4/tcp_mem", its 16 bytes and
/// the terminating zero, compared byte by byte in a loop
/// `__pragma_loop_unroll_full` unrolls); 0 where
/// `bpf_sysctl_get_current_value` answers below 0 or at `MAX_VALUE_STR_LEN`
/// (`0x40`) and above for the 64 bytes of `char value[MAX_VALUE_STR_LEN]`;
/// then three `bpf_strtoul(value + off, MAX_ULONG_STR_LEN, 0, tcp_mem + i)`
/// calls (`MAX_ULONG_STR_LEN` `0xF`, `unsigned char i, off`, the unrolled
/// loop over `ARRAY_SIZE(tcp_mem)`), 0 where an answer lies at 0 and below or
/// past `MAX_ULONG_STR_LEN`, `off += ret & MAX_ULONG_STR_LEN` past each; and
/// `tcp_mem[0] < tcp_mem[1] && tcp_mem[1] < tcp_mem[2]` at the end. `volatile
/// int ret` reads as a local of the body. `.result = OP_EPERM` (twice) and
/// `SUCCESS`, each arising at the access past the load (`load_sysctl_prog`
/// answering -1 where `bpf_prog_test_load` fails): the kernel loads the
/// three programs.
const _: () = {
    const MAX_ULONG_STR_LEN: i32 = 0xF;
    const MAX_VALUE_STR_LEN: i32 = 0x40;
    const TCP_MEM_NAME: [u8; 17] = *b"net/ipv4/tcp_mem\0";

    #[inline(always)]
    fn is_tcp_mem(ctx: *const u8) -> i32 {
        let mut name = [0_u8; 17];
        let ret = low32(
            bpf_sysctl_get_name(ctx, name.as_mut_ptr(), 17, 0).cast_unsigned(),
        )
        .cast_signed();
        if ret < 0 || ret != 17 - 1 {
            return 0;
        }
        let mut i: u8 = 0;
        while usize::from(i) < TCP_MEM_NAME.len() {
            if name[usize::from(i)] != TCP_MEM_NAME[usize::from(i)] {
                return 0;
            }
            i = i.wrapping_add(1);
        }
        1
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro sysctl_tcp_mem($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(context: &[u8; 8]) -> u64 {
                let ctx = context.as_ptr();
                let mut tcp_mem: [u64; 3] = [0, 0, 0];
                let mut value = MaybeUninit::<[u8; 0x40]>::uninit();
                let mut off: u8 = 0;
                if load32(ctx, 0) != 0 {
                    return bounded(0, 0, 1);
                }
                if is_tcp_mem(ctx) == 0 {
                    return bounded(0, 0, 1);
                }
                let mut ret = low32(
                    bpf_sysctl_get_current_value(
                        ctx,
                        value.as_mut_ptr().cast(),
                        u64::from(MAX_VALUE_STR_LEN.cast_unsigned()),
                    )
                    .cast_unsigned(),
                )
                .cast_signed();
                if ret < 0 || ret >= MAX_VALUE_STR_LEN {
                    return bounded(0, 0, 1);
                }
                let mut i: u8 = 0;
                while usize::from(i) < tcp_mem.len() {
                    ret = low32(
                        bpf_strtoul(
                            value
                                .as_ptr()
                                .cast::<u8>()
                                .wrapping_add(usize::from(off)),
                            u64::from(MAX_ULONG_STR_LEN.cast_unsigned()),
                            0,
                            tcp_mem.as_mut_ptr().wrapping_add(usize::from(i)),
                        )
                        .cast_unsigned(),
                    )
                    .cast_signed();
                    if ret <= 0 || ret > MAX_ULONG_STR_LEN {
                        return bounded(0, 0, 1);
                    }
                    off = off.wrapping_add(low8(u64::from(
                        (ret & MAX_ULONG_STR_LEN).cast_unsigned(),
                    )));
                    i = i.wrapping_add(1);
                }
                let r0 = u64::from(
                    tcp_mem[0] < tcp_mem[1] && tcp_mem[1] < tcp_mem[2],
                );
                bounded(r0, 0, 1)
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    sysctl_tcp_mem!(
        sysctl_c_prog_deny_all_writes,
        sysctl_c_prog_deny_access_by_name,
        sysctl_c_prog_read_tcp_mem,
    );
};
