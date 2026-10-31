//! The context: the fields of `struct __sk_buff`, `struct sk_msg_md`, `struct
//! bpf_sk_lookup`, `struct bpf_sock_addr`, `struct bpf_perf_event_data` and the
//! argument arrays of the tracing programs each program type reads and
//! writes, at the sizes, offsets and alignments the kernel admits per field;
//! the padding and the bytes past each struct; the moved, variable and
//! negative context pointers; the record of a `tracepoint` program
//! ([`TraceEntry`]) and the 65535 bytes of a `syscall` context ([`Syscall`]);
//! the context handed to helpers and kfuncs; the packets and kernel objects a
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
//! - `progs/test_xdp_devmap_helpers.c`, with the verdict
//!   `prog_tests/xdp_devmap_attach.c` states on its `__open_and_load`:
//!   `xdpdm_devlog`.
//! - `progs/test_pkt_md_access.c`, with the verdict
//!   `prog_tests/pkt_md_access.c` states on its load: `test_pkt_md_access`.
//! - `progs/test_skb_ctx.c`, with the verdict `prog_tests/skb_ctx.c` states on
//!   its load: `process`.
//! - `progs/cgroup_skb_direct_packet_access.c`, with the verdict
//!   `prog_tests/cgroup_skb_direct_packet_access.c` states on its
//!   `__open_and_load`: `direct_packet_access`.
//! - `progs/fentry_test.c` and `progs/fexit_test.c`, with the verdicts
//!   `prog_tests/fentry_test.c` and `prog_tests/fexit_test.c` state on their
//!   `__load`: `test1` to `test8` of each.
//! - `progs/fentry_many_args.c` and `progs/fexit_many_args.c`, with the
//!   verdicts `prog_tests/fentry_test.c` and `prog_tests/fexit_test.c` state on
//!   their `__open_and_load`: `test1` to `test3` of each.
//! - `progs/get_func_args_test.c` and `progs/get_func_args_fsession_test.c`,
//!   with the verdicts `prog_tests/get_func_args_test.c` states on their
//!   `__open_and_load`: `test1`, `test2`, `fmod_ret_test`, `fexit_test`,
//!   `tp_test1`, `tp_test2`; `test1`.
//! - `progs/get_func_ip_test.c`, `progs/get_func_ip_uprobe_test.c` and
//!   `progs/get_func_ip_fsession_test.c`, with the verdicts
//!   `prog_tests/get_func_ip_test.c` states on their loads: `test1` to `test8`;
//!   `test1`; `test1`.
//! - `progs/tracing_struct.c`, `progs/tracing_struct_many_args.c` and
//!   `progs/tracing_struct_int128.c`, with the verdicts
//!   `prog_tests/tracing_struct.c` states on their `__open_and_load`:
//!   `test_struct_arg_1` to `test_struct_arg_11`, `test_union_arg_1`,
//!   `test_union_arg_2`; `test_struct_many_args_1` to
//!   `test_struct_many_args_6`; `test_int128_arg_fexit`.
//! - `progs/test_vmlinux.c`, with the verdict `prog_tests/vmlinux.c` states on
//!   `test_vmlinux__load`: `handle__tp`, `handle__raw_tp`, `handle__tp_btf`,
//!   `handle__kprobe`, `handle__fentry`.
//! - `progs/modify_return.c`, with the verdict `prog_tests/modify_return.c`
//!   states on its `__open_and_load`: `fentry_test`, `fmod_ret_test`,
//!   `fexit_test`, `fentry_test2`, `fmod_ret_test2`, `fexit_test2`.
//! - `progs/test_overhead.c`, with the verdict `prog_tests/test_overhead.c`
//!   states on `bpf_object__load`: `prog1` to `prog5`.
//! - `progs/test_trampoline_count.c`, with the verdict
//!   `prog_tests/trampoline_count.c` states on `bpf_object__load`:
//!   `fentry_test`, `fmod_ret_test`, `fexit_test`.
//! - `progs/test_bpf_cookie.c`, with the verdict `prog_tests/bpf_cookie.c`
//!   states on its `__open_and_load`: `handle_kprobe`, `handle_kretprobe`,
//!   `handle_uprobe`, `handle_uretprobe`, `handle_tp1`, `handle_tp2`,
//!   `handle_tp3`, `handle_pe`, `handle_raw_tp`, `handle_tp_btf`,
//!   `fentry_test1`, `fexit_test1`, `fmod_ret_test`, `test_int_hook`.
//! - `progs/fsession_test.c`, with the verdict `prog_tests/fsession_test.c`
//!   states on `fsession_test__load`: `test1` to `test11`.
//! - `progs/kprobe_multi.c`, with the verdicts `prog_tests/kprobe_multi_test.c`
//!   and `prog_tests/kprobe_multi_testmod_test.c` state on its
//!   `__open_and_load`: `trigger`, `test_kprobe`, `test_kretprobe`,
//!   `test_kprobe_manual`, `test_kretprobe_manual`, `test_kprobe_testmod`,
//!   `test_kretprobe_testmod`.
//! - `progs/kprobe_multi_empty.c`, `progs/kprobe_multi_override.c`,
//!   `progs/kprobe_multi_session.c`, `progs/kprobe_multi_session_cookie.c` and
//!   `progs/kprobe_multi_sleepable.c`, with the verdicts
//!   `prog_tests/kprobe_multi_test.c` states on their loads:
//!   `test_kprobe_empty`; `test_override`, `test_kprobe_override`; `trigger`,
//!   `test_kprobe`, `test_kprobe_syms`; `trigger`, `test_kprobe_1` to
//!   `test_kprobe_3`; `handle_kprobe_multi_sleepable`, `fentry`.
//! - `progs/test_raw_tp_test_run.c`, `progs/test_perf_link.c`,
//!   `progs/test_perf_skip.c`, `progs/test_tracepoint.c`,
//!   `progs/test_tc_bpf.c`, `progs/test_link_pinning.c`,
//!   `progs/test_autoattach.c`, `progs/get_smp_processor_id.c`,
//!   `progs/get_cgroup_id_kern.c`, `progs/test_enable_stats.c` and
//!   `progs/test_time_tai.c`, with the verdicts `prog_tests/raw_tp_test_run.c`,
//!   `prog_tests/perf_link.c`, `prog_tests/perf_skip.c`,
//!   `prog_tests/task_fd_query_tp.c`, `prog_tests/tc_bpf.c`,
//!   `prog_tests/link_pinning.c`, `prog_tests/autoattach.c`,
//!   `prog_tests/get_smp_processor_id.c`,
//!   `prog_tests/cgroup_get_current_cgroup_id.c`, `prog_tests/enable_stats.c`
//!   and `prog_tests/time_tai.c` state on their loads: `rename`; `handler`;
//!   `handler`; `oncpu`; `cls`, `pkt_ptr`; `raw_tp_prog`, `tp_btf_prog`;
//!   `prog1`, `prog2`; `call_bpf_get_smp_processor_id`; `trace`;
//!   `test_enable_stats`; `time_tai`.
//! - `progs/bind4_prog.c`, `progs/bind6_prog.c`, `progs/connect4_prog.c`,
//!   `progs/connect6_prog.c`, `progs/connect_unix_prog.c`,
//!   `progs/sendmsg4_prog.c`, `progs/sendmsg6_prog.c`,
//!   `progs/sendmsg_unix_prog.c`, `progs/recvmsg4_prog.c`,
//!   `progs/recvmsg6_prog.c`, `progs/recvmsg_unix_prog.c`,
//!   `progs/getsockname4_prog.c`, `progs/getsockname6_prog.c`,
//!   `progs/getsockname_unix_prog.c`, `progs/getpeername4_prog.c`,
//!   `progs/getpeername6_prog.c`, `progs/getpeername_unix_prog.c` and
//!   `progs/sock_addr_kern.c`, with the verdicts `prog_tests/sock_addr.c`
//!   states through `BPF_SKEL_FUNCS`, `BPF_SKEL_FUNCS_RAW` and
//!   `sock_addr_kern__open_and_load`: `bind_v4_prog`, `bind_v4_deny_prog`;
//!   `bind_v6_prog`, `bind_v6_deny_prog`; `connect_v4_prog` with the global
//!   `do_bind`, `connect_v4_deny_prog`; `connect_v6_prog`,
//!   `connect_v6_deny_prog`; `connect_unix_prog`, `connect_unix_deny_prog`,
//!   `sendmsg_unix_prog`, `sendmsg_unix_deny_prog`, `recvmsg_unix_prog`,
//!   `getsockname_unix_prog`, `getpeername_unix_prog`; `sendmsg_v4_prog`,
//!   `sendmsg_v4_deny_prog`; `sendmsg_v6_prog`, `sendmsg_v6_v4mapped_prog`,
//!   `sendmsg_v6_wildcard_prog`, `sendmsg_v6_preserve_dst_prog`,
//!   `sendmsg_v6_deny_prog`; `recvmsg4_prog`, `recvmsg6_prog`;
//!   `getsockname_v4_prog`, `getsockname_v6_prog`, `getpeername_v4_prog`,
//!   `getpeername_v6_prog`; `init_sock`, `close_sock`, `kernel_connect`,
//!   `kernel_bind`, `kernel_listen`, `kernel_sendmsg`, `sock_sendmsg`,
//!   `kernel_getsockname`, `kernel_getpeername`; and the six "load prog with
//!   wrong expected attach type" loads of `bind_v4_prog`, `bind_v6_prog`,
//!   `connect_v4_prog`, `connect_v6_prog`, `sendmsg_v4_prog` and
//!   `sendmsg_v6_prog` (`LOAD_REJECT`).
//! - `progs/bind_perm.c`, `progs/connect4_dropper.c`,
//!   `progs/connect_force_port4.c`, `progs/connect_force_port6.c` and
//!   `progs/connect_ping.c`, with the verdicts `prog_tests/bind_perm.c`,
//!   `prog_tests/cgroup_v1v2.c`, `prog_tests/connect_force_port.c` and
//!   `prog_tests/connect_ping.c` state on their loads: `bind_v4_prog`,
//!   `bind_v6_prog`; `connect_v4_dropper`; `connect4`, `getsockname4`,
//!   `getpeername4`; `connect6`, `getsockname6`, `getpeername6`;
//!   `connect_v4_prog`, `connect_v6_prog`.
//! - `progs/sockopt_inherit.c`, `progs/sockopt_multi.c`,
//!   `progs/sockopt_qos_to_cc.c`, `progs/sockopt_sk.c`,
//!   `progs/setget_sockopt.c`, `progs/cgroup_getset_retval_getsockopt.c` and
//!   `progs/cgroup_getset_retval_setsockopt.c`, with the verdicts
//!   `prog_tests/sockopt_inherit.c`, `prog_tests/sockopt_multi.c`,
//!   `prog_tests/sockopt_qos_to_cc.c`, `prog_tests/sockopt_sk.c`,
//!   `prog_tests/setget_sockopt.c` and `prog_tests/cgroup_getset_retval.c`
//!   state on their loads: `_getsockopt`, `_setsockopt`; `_getsockopt_child`,
//!   `_getsockopt_parent`, `_setsockopt`; `sockopt_qos_to_cc`; `_getsockopt`,
//!   `_setsockopt`; `socket_post_create`, `_getsockopt`, `skops_sockopt`;
//!   `get_retval`, `set_eisconn`, `clear_retval`; `get_retval`, `set_eunatch`,
//!   `set_eisconn`, `legacy_eperm`.
//! - `progs/cgroup_getset_retval_hooks.c`, with the verdicts
//!   `test_exposed_hooks` of `prog_tests/cgroup_getset_retval.c` states on each
//!   program alone: the 14 loads `sock_create` to `sock_release` and the 9
//!   `-EINVAL` loads `ingress`, `egress`, `sock_ops`, `recvmsg4`, `recvmsg6`,
//!   `getpeername4`, `getpeername6`, `getsockname4`, `getsockname6`.
//! - `progs/tcp_rtt.c`, `progs/test_tcpnotify_kern.c`, `progs/netcnt_prog.c`,
//!   `progs/sock_ops_get_sk.c` and `progs/test_tcpbpf_kern.c`, with the
//!   verdicts `prog_tests/tcp_rtt.c`, `test_tcpnotify_user.c`,
//!   `prog_tests/netcnt.c`, `prog_tests/sock_ops_get_sk.c` and
//!   `prog_tests/tcpbpf_user.c` state on their loads: `_sockops`; `bpf_testcb`;
//!   `bpf_nextcnt`; `sock_ops_get_sk_same_reg`, `sock_ops_get_field_same_reg`,
//!   `sock_ops_get_sk_diff_reg`; `bpf_testcb`.
//! - `progs/kprobe_write_ctx.c`, with the verdicts `prog_tests/attach_probe.c`
//!   states on `kprobe_write_ctx__open_and_load` and on the two
//!   `kprobe_write_ctx__load` of `test_freplace_kprobe_write_ctx`:
//!   `kprobe_write_ctx`, `kprobe_multi_write_ctx`, `kprobe_dummy`, `fentry`,
//!   `freplace_kprobe`.
//! - `progs/test_lirc_mode2_kern.c`, with the verdict `test_lirc_mode2_user.c`
//!   states on `bpf_prog_test_load`: `bpf_decoder`.
//! - `progs/dev_cgroup.c`, `progs/cgroup_ancestor.c`, `progs/cgroup_mprog.c`,
//!   `progs/cgroup_preorder.c`, `progs/prepare.c`, `progs/test_cgroup_link.c`
//!   and `progs/test_netfilter_link_attach.c`, with the verdicts
//!   `prog_tests/cgroup_dev.c`, `prog_tests/cgroup_ancestor.c`,
//!   `prog_tests/cgroup_mprog_opts.c`, `prog_tests/cgroup_preorder.c`,
//!   `prog_tests/prepare.c`, `prog_tests/cgroup_link.c` and
//!   `prog_tests/netfilter_link_attach.c` state on their loads: `bpf_prog1`;
//!   `log_cgroup_id`; `getsockopt_1` to `getsockopt_4`; `child`, `child_2`,
//!   `parent`, `parent_2`; `program`; `egress`, `egress_alt`;
//!   `nf_link_attach_test`.
//! - `progs/bpf_syscall_macro.c`, with the verdict
//!   `prog_tests/test_bpf_syscall_macro.c` states on `bpf_syscall_macro__load`:
//!   `handle_sys_prctl`, `prctl_enter`, `splice_enter`.
//! - `progs/net_timestamping.c`, `progs/test_misc_tcp_hdr_options.c` and
//!   `progs/test_tcp_hdr_options.c` with `test_tcp_hdr_options.h`, with the
//!   verdicts `prog_tests/net_timestamping.c` and
//!   `prog_tests/tcp_hdr_options.c` state on their `__open_and_load`:
//!   `trace_tcp_sendmsg_locked`, `skops_sockopt`; `misc_estab`; `estab`.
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
//! bpf_sock_addr` 72 bytes (`user_family` 0, `user_ip4` 4, `user_ip6` 8,
//! `user_port` 24, `family` 28, `type` 32, `protocol` 36, `msg_src_ip4` 40,
//! `msg_src_ip6` 44, `sk` 64); `struct bpf_sockopt` 40 bytes (`sk` 0,
//! `optval` 8, `optval_end` 16, `level` 24, `optname` 28, `optlen` 32,
//! `retval` 36);
//! `struct bpf_sysctl` 8 bytes (`write` 0, `file_pos` 4);
//! `struct bpf_sock_ops` 224 bytes (`op` 0, `args` 4, `local_port` 68,
//! `bpf_sock_ops_cb_flags` 84, `sk` 184, `skb_data` 192, `skb_data_end`
//! 200, `skb_len` 208, `skb_tcp_flags` 212, `skb_hwtstamp` 216), whose
//! TCP header bytes from `skb_data` to `skb_data_end` read as the packet
//! slice the caller passes (`packet: &[u8]`); `struct bpf_sock` 80 bytes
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
    fn context_stores_via_bpf_atomic(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let r0: u64 = 0;
        // SAFETY: the atomic adds `w0` to the 4 bytes of `mark`.
        unsafe {
            AtomicU32::from_ptr(
                ptr::from_mut(context).cast::<u8>().wrapping_add(8).cast(),
            )
        }
        .fetch_add(low32(r0), Relaxed);
        r0
    }

    #[inline(never)]
    fn make_ptr_to_ctx_unusable(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut r1 = ptr::from_ref(context).cast::<u8>();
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
    fn unmodified_ctx_pointer_to_helper(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r2: u64 = 0;
        bpf_csum_update(context, u64::from(low32(r2)));
        0
    }

    #[inline(never)]
    fn ctx_pointer_to_helper_1(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r1 = context.wrapping_offset(-612);
        let r2: u64 = 0;
        bpf_csum_update(r1, u64::from(low32(r2)));
        0
    }

    #[inline(never)]
    fn ctx_pointer_to_helper_2(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r1 = context.wrapping_offset(-612);
        bpf_get_socket_cookie(r1);
        0
    }

    #[inline(never)]
    fn ctx_pointer_to_helper_3(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut r1 = ptr::from_ref(context).cast::<u8>();
        let mut r3 = load32(r1, 0);
        r3 &= 4;
        r1 = r1.wrapping_add(offset(r3));
        let r2: u64 = 0;
        bpf_csum_update(r1, u64::from(low32(r2)));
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
    fn or_null_check_1_ctx(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP6_SENDMSG,
        >,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        bpf_get_netns_cookie(context);
        0
    }

    #[inline(never)]
    fn or_null_check_2_null(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP6_SENDMSG,
        >,
    ) -> u64 {
        let r1: u64 = 0;
        bpf_get_netns_cookie(ptr::with_exposed_provenance(offset(r1)));
        0
    }

    #[inline(never)]
    fn or_null_check_3_1(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP6_SENDMSG,
        >,
    ) -> u64 {
        let r1: u64 = 1;
        bpf_get_netns_cookie(ptr::with_exposed_provenance(offset(r1)));
        0
    }

    #[inline(never)]
    fn null_check_4_ctx_const(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP6_SENDMSG,
        >,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r1 = context.wrapping_offset(-612);
        bpf_get_netns_cookie(r1);
        0
    }

    #[inline(never)]
    fn null_check_5_null_connect(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
    ) -> u64 {
        let r1: u64 = 0;
        bpf_get_netns_cookie(ptr::with_exposed_provenance(offset(r1)));
        0
    }

    #[inline(never)]
    fn null_check_6_null_bind(
        _context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET4_POST_BIND,
        >,
    ) -> u64 {
        let r1: u64 = 0;
        bpf_get_netns_cookie(ptr::with_exposed_provenance(offset(r1)));
        0
    }

    #[inline(never)]
    fn null_check_7_ctx_bind(
        context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET4_POST_BIND,
        >,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        bpf_get_socket_cookie(context);
        0
    }

    #[inline(never)]
    fn null_check_8_null_bind(
        _context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET4_POST_BIND,
        >,
    ) -> u64 {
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
    fn invalid_narrow_loadbpf_sockoptsk(
        _context: &BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
    ) -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sockoptoptval(
        _context: &BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
    ) -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sockoptoptval_end(
        _context: &BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
    ) -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn invalid_narrow_load__sk_buffsk(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sock_addrsk(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_BIND,
        >,
    ) -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sock_opssk(
        _context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sock_opsskb_data(
        _context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sock_opsskb_data_end(
        _context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn invalid_narrow_loadbpf_sock_opsskb_hwtstamp(
        _context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u64 {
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
    fn unaligned_ctx_access___sk_buffdata(
        _context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
    ) -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn unaligned_ctx_access_bpf_nf_ctxskb(
        _context: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn padding_ctx_access_bpf_sock_addr(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_BIND,
        >,
    ) -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn padding_ctx_access_bpf_sk_lookup(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
    ) -> u64 {
        let _r1 = load16(ptr::from_ref(context).cast::<u8>(), 38);
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn padding_ctx_access___sk_buff(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn padding_ctx_access_bpf_sock(
        _context: &BpfSock<
            BPF_PROG_TYPE_CGROUP_SOCK,
            BPF_CGROUP_INET4_POST_BIND,
        >,
    ) -> u64 {
        let _r1 = ended();
        0
    }

    #[inline(never)]
    fn padding_ctx_access_sk_reuseport_md(
        _context: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT,
        >,
    ) -> u64 {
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
    fn syscall_ctx_fixed_off_write(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let p = ptr::from_mut(context).cast::<u8>();
        store32(p, 0, 0);
        store32(p, 4, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_fixed_off_read(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let p = ptr::from_ref(context).cast::<u8>();
        let _val = load32(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_unaligned_fixed_off_read(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let p = ptr::from_ref(context).cast::<u8>();
        let _val = load32(p, 2);
        0
    }

    #[inline(never)]
    fn syscall_ctx_unaligned_fixed_off_write(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let p = ptr::from_mut(context).cast::<u8>();
        store32(p, 2, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_var_off_read(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_ref(context).cast::<u8>();
        off &= 0xfc;
        p = p.wrapping_add(offset(off));
        let _val = load32(p, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_var_off_write(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_mut(context).cast::<u8>();
        off &= 0xfc;
        p = p.wrapping_add(offset(off));
        store32(p, 0, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_unaligned_var_off_read(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_ref(context).cast::<u8>();
        off &= 0xfc;
        off += 2;
        p = p.wrapping_add(offset(off));
        let _val = load32(p, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_unaligned_var_off_write(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_mut(context).cast::<u8>();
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
    fn syscall_ctx_u16_max_fixed_off(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut p = ptr::from_ref(context).cast::<u8>();
        p = p.wrapping_add(65535);
        let _val = load32(p, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_u16_max_var_off(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_ref(context).cast::<u8>();
        off &= 0xffff;
        off += 1;
        p = p.wrapping_add(offset(off));
        let _val = load32(p, 0);
        0
    }

    #[inline(never)]
    fn syscall_ctx_neg_var_off(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_ref(context).cast::<u8>();
        off &= 4;
        p = p.wrapping_sub(offset(off));
        load32(p, 0)
    }

    #[inline(never)]
    fn syscall_ctx_unbounded_var_off(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_ref(context).cast::<u8>();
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
/// `data` of `bpf_snprintf` over the `.rodata` format `ctx_snprintf_fmt`
/// ("") and the `dst` of `bpf_probe_read_kernel`; then
/// the regions past the 65535 bytes ("syscall: reject helper read ctx past
/// U16_MAX with fixed offset" to "... write ... with variable offset"): 4
/// bytes at 65535 and at `(bpf_get_prandom_u32() & 0xffff) + 1`. `__success`
/// for the ten programs inside the 65535 bytes, `__failure
/// __msg("outside of the allowed memory range")` for the four past them:
/// the kernel loads the ten and ends the load of the four.
const _: () = {
    static CTX_STRNCMP_TARGET: [u8; 4] = *b"ctx\0";
    static CTX_SNPRINTF_FMT: [u8; 1] = *b"\0";

    #[inline(never)]
    fn syscall_ctx_helper_fixed_off_read(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut p = ptr::from_ref(context).cast::<u8>();
        p = p.wrapping_add(4);
        bpf_strncmp(p, 4, CTX_STRNCMP_TARGET.as_ptr())
    }

    #[inline(never)]
    fn syscall_ctx_helper_fixed_off_write(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut p = ptr::from_mut(context).cast::<u8>();
        p = p.wrapping_add(4);
        bpf_probe_read_kernel(p, 4, ptr::null())
    }

    #[inline(never)]
    fn syscall_ctx_helper_unaligned_fixed_off_read(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut p = ptr::from_ref(context).cast::<u8>();
        p = p.wrapping_add(2);
        bpf_strncmp(p, 4, CTX_STRNCMP_TARGET.as_ptr())
    }

    #[inline(never)]
    fn syscall_ctx_helper_unaligned_fixed_off_write(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut p = ptr::from_mut(context).cast::<u8>();
        p = p.wrapping_add(2);
        bpf_probe_read_kernel(p, 4, ptr::null())
    }

    #[inline(never)]
    fn syscall_ctx_helper_var_off_read(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_ref(context).cast::<u8>();
        off &= 0xfc;
        p = p.wrapping_add(offset(off));
        bpf_strncmp(p, 4, CTX_STRNCMP_TARGET.as_ptr())
    }

    #[inline(never)]
    fn syscall_ctx_helper_var_off_write(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_mut(context).cast::<u8>();
        off &= 0xfc;
        p = p.wrapping_add(offset(off));
        bpf_probe_read_kernel(p, 4, ptr::null())
    }

    #[inline(never)]
    fn syscall_ctx_helper_unaligned_var_off_read(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_ref(context).cast::<u8>();
        off &= 0xfc;
        off += 2;
        p = p.wrapping_add(offset(off));
        bpf_strncmp(p, 4, CTX_STRNCMP_TARGET.as_ptr())
    }

    #[inline(never)]
    fn syscall_ctx_helper_unaligned_var_off_write(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_mut(context).cast::<u8>();
        off &= 0xfc;
        off += 2;
        p = p.wrapping_add(offset(off));
        bpf_probe_read_kernel(p, 4, ptr::null())
    }

    #[inline(never)]
    fn syscall_ctx_helper_u16_max_fixed_off_read(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut p = ptr::from_ref(context).cast::<u8>();
        p = p.wrapping_add(65535);
        bpf_strncmp(p, 4, CTX_STRNCMP_TARGET.as_ptr())
    }

    #[inline(never)]
    fn syscall_ctx_helper_u16_max_fixed_off_write(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut p = ptr::from_mut(context).cast::<u8>();
        p = p.wrapping_add(65535);
        bpf_probe_read_kernel(p, 4, ptr::null())
    }

    #[inline(never)]
    fn syscall_ctx_helper_u16_max_var_off_read(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_ref(context).cast::<u8>();
        off &= 0xffff;
        off += 1;
        p = p.wrapping_add(offset(off));
        bpf_strncmp(p, 4, CTX_STRNCMP_TARGET.as_ptr())
    }

    #[inline(never)]
    fn syscall_ctx_helper_u16_max_var_off_write(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_mut(context).cast::<u8>();
        off &= 0xffff;
        off += 1;
        p = p.wrapping_add(offset(off));
        bpf_probe_read_kernel(p, 4, ptr::null())
    }

    #[inline(never)]
    fn syscall_ctx_helper_zero_sized_read(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        bpf_snprintf(
            ptr::null_mut(),
            0,
            CTX_SNPRINTF_FMT.as_ptr(),
            ptr::from_ref(context).cast(),
            0,
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn syscall_ctx_helper_zero_sized_write(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        bpf_probe_read_kernel(
            ptr::from_mut(context).cast::<u8>(),
            0,
            ptr::null(),
        )
        .cast_signed()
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
        syscall_ctx_helper_zero_sized_write,
        => [LinuxSafe, XDP]
    );
    pending!(syscall_ctx_helper_zero_sized_read => [LinuxSafe, XDP]);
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
    fn syscall_ctx_kfunc_fixed_off(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut p = ptr::from_mut(context).cast::<u8>();
        p = p.wrapping_add(4);
        bpf_kfunc_call_test_mem_len_pass1(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_kfunc_var_off(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_mut(context).cast::<u8>();
        off &= 0xfc;
        p = p.wrapping_add(offset(off));
        bpf_kfunc_call_test_mem_len_pass1(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_kfunc_unaligned_fixed_off(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut p = ptr::from_mut(context).cast::<u8>();
        p = p.wrapping_add(2);
        bpf_kfunc_call_test_mem_len_pass1(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_kfunc_unaligned_var_off(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_mut(context).cast::<u8>();
        off &= 0xfc;
        off += 2;
        p = p.wrapping_add(offset(off));
        bpf_kfunc_call_test_mem_len_pass1(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_kfunc_u16_max_fixed_off(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut p = ptr::from_mut(context).cast::<u8>();
        p = p.wrapping_add(65535);
        bpf_kfunc_call_test_mem_len_pass1(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_kfunc_u16_max_var_off(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
        random: u32,
    ) -> u64 {
        sleepable();
        let mut off = u64::from(random);
        let mut p = ptr::from_mut(context).cast::<u8>();
        off &= 0xffff;
        off += 1;
        p = p.wrapping_add(offset(off));
        bpf_kfunc_call_test_mem_len_pass1(p, 4);
        0
    }

    #[inline(never)]
    fn syscall_ctx_kfunc_zero_sized(
        context: &mut Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        bpf_kfunc_call_test_mem_len_pass1(
            ptr::from_mut(context).cast::<u8>(),
            0,
        );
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
/// variable one handed to `bpf_strncmp` against the `.rodata` string
/// `ctx_strncmp_target` ("ctx") and to `bpf_probe_read_kernel`, the unmoved
/// context as the 0 bytes of `bpf_snprintf` over the `.rodata` format
/// `ctx_snprintf_fmt` ("") and of `bpf_probe_read_kernel`; and the same three
/// to the kfunc `bpf_kfunc_call_test_mem_len_pass1`. Each row spells one
/// program type:
/// its line, the context of the program type (`struct pt_regs` of 168
/// bytes, the record of 8192 bytes of `PERF_MAX_TRACE_SIZE`, the 12 arguments
/// of a raw tracepoint and of a writable one, the two arguments of
/// `bpf_modify_return_test`, `struct bpf_cgroup_dev_ctx` of 12 bytes,
/// `struct bpf_nf_ctx` of 16 bytes), the fixed offset (`offsetof(struct
/// bpf_nf_ctx, skb)` for `netfilter`), the load of `load_t`, then the twelve
/// names. `__success` for the fixed load; `__failure` with `__msg("variable ctx
/// access var_off=")`, `__msg("invalid bpf_context access")`,
/// `__msg("dereference of modified ctx ptr")`, `__msg("R4 type=ctx
/// expected=fp")` and `__msg("R1 type=ctx expected=fp")` for the other
/// eleven: the kernel loads the first program of each row and ends the
/// load of the other eleven.
const _: () = {
    static CTX_STRNCMP_TARGET: [u8; 4] = *b"ctx\0";
    static CTX_SNPRINTF_FMT: [u8; 1] = *b"\0";

    #[rustc_macro_transparency = "semiopaque"]
    macro no_rewrite_ctx_access($(
        $line:literal [$ctx:ty] $off:literal $load:ident:
            $fixed:ident, $var:ident, $neg:ident,
            $helper_read_fixed:ident, $helper_write_fixed:ident,
            $helper_read_var:ident, $helper_write_var:ident,
            $helper_read_zero:ident, $helper_write_zero:ident,
            $kfunc_fixed:ident, $kfunc_var:ident, $kfunc_zero:ident;
    )+) {
        $(
            #[inline(never)]
            fn $fixed(context: &$ctx) -> u64 {
                let p = ptr::from_ref(context).cast::<u8>();
                let _val = $load(p, $off);
                0
            }

            #[inline(never)]
            fn $var(context: &$ctx, random: u32) -> u64 {
                let mut off_var = u64::from(random);
                let mut p = ptr::from_ref(context).cast::<u8>();
                off_var &= 4;
                p = p.wrapping_add(offset(off_var));
                $load(p, 0)
            }

            #[inline(never)]
            fn $neg(context: &$ctx) -> u64 {
                let mut p = ptr::from_ref(context).cast::<u8>();
                p = p.wrapping_sub(612);
                $load(p, 0)
            }

            #[inline(never)]
            fn $helper_read_fixed(context: &$ctx) -> u64 {
                let mut p = ptr::from_ref(context).cast::<u8>();
                p = p.wrapping_add($off);
                bpf_strncmp(p, 4, CTX_STRNCMP_TARGET.as_ptr())
            }

            #[inline(never)]
            fn $helper_write_fixed(context: &mut $ctx) -> u64 {
                let mut p = ptr::from_mut(context).cast::<u8>();
                p = p.wrapping_add($off);
                bpf_probe_read_kernel(p, 4, ptr::null())
            }

            #[inline(never)]
            fn $helper_read_var(context: &$ctx, random: u32) -> u64 {
                let mut off_var = u64::from(random);
                let mut p = ptr::from_ref(context).cast::<u8>();
                off_var &= 4;
                p = p.wrapping_add(offset(off_var));
                bpf_strncmp(p, 4, CTX_STRNCMP_TARGET.as_ptr())
            }

            #[inline(never)]
            fn $helper_write_var(
                context: &mut $ctx,
                random: u32,
            ) -> u64 {
                let mut off_var = u64::from(random);
                let mut p = ptr::from_mut(context).cast::<u8>();
                off_var &= 4;
                p = p.wrapping_add(offset(off_var));
                bpf_probe_read_kernel(p, 4, ptr::null())
            }

            #[inline(never)]
            fn $helper_read_zero(context: &$ctx) -> u64 {
                bpf_snprintf(
                    ptr::null_mut(),
                    0,
                    CTX_SNPRINTF_FMT.as_ptr(),
                    ptr::from_ref(context).cast::<u8>().cast(),
                    0,
                ).cast_signed()
                .cast_unsigned()
            }

            #[inline(never)]
            fn $helper_write_zero(context: &mut $ctx) -> u64 {
                bpf_probe_read_kernel(ptr::from_mut(context).cast::<u8>(), 0, ptr::null()).cast_signed()
                    .cast_unsigned()
            }

            #[inline(never)]
            fn $kfunc_fixed(context: &mut $ctx) -> u64 {
                let mut p = ptr::from_mut(context).cast::<u8>();
                p = p.wrapping_add($off);
                bpf_kfunc_call_test_mem_len_pass1(p, 4);
                0
            }

            #[inline(never)]
            fn $kfunc_var(context: &mut $ctx, random: u32) -> u64 {
                let mut off_var = u64::from(random);
                let mut p = ptr::from_mut(context).cast::<u8>();
                off_var &= 4;
                p = p.wrapping_add(offset(off_var));
                bpf_kfunc_call_test_mem_len_pass1(p, 4);
                0
            }

            #[inline(never)]
            fn $kfunc_zero(context: &mut $ctx) -> u64 {
                bpf_kfunc_call_test_mem_len_pass1(ptr::from_mut(context).cast::<u8>(), 0);
                0
            }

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
        854 [PtRegs<BPF_PROG_TYPE_KPROBE>] 8 load64:
            no_rewrite_kprobe_fixed, no_rewrite_kprobe_var,
            no_rewrite_kprobe_neg, no_rewrite_kprobe_helper_read_fixed,
            no_rewrite_kprobe_helper_write_fixed,
            no_rewrite_kprobe_helper_read_var,
            no_rewrite_kprobe_helper_write_var,
            no_rewrite_kprobe_helper_read_zero,
            no_rewrite_kprobe_helper_write_zero,
            no_rewrite_kprobe_kfunc_fixed, no_rewrite_kprobe_kfunc_var,
            no_rewrite_kprobe_kfunc_zero;
        855 [TraceEntry<BPF_PROG_TYPE_TRACEPOINT>] 8 load64:
            no_rewrite_tp_fixed, no_rewrite_tp_var, no_rewrite_tp_neg,
            no_rewrite_tp_helper_read_fixed, no_rewrite_tp_helper_write_fixed,
            no_rewrite_tp_helper_read_var, no_rewrite_tp_helper_write_var,
            no_rewrite_tp_helper_read_zero, no_rewrite_tp_helper_write_zero,
            no_rewrite_tp_kfunc_fixed, no_rewrite_tp_kfunc_var,
            no_rewrite_tp_kfunc_zero;
        856 [BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>] 8 load64:
            no_rewrite_raw_tp_fixed, no_rewrite_raw_tp_var,
            no_rewrite_raw_tp_neg, no_rewrite_raw_tp_helper_read_fixed,
            no_rewrite_raw_tp_helper_write_fixed,
            no_rewrite_raw_tp_helper_read_var,
            no_rewrite_raw_tp_helper_write_var,
            no_rewrite_raw_tp_helper_read_zero,
            no_rewrite_raw_tp_helper_write_zero,
            no_rewrite_raw_tp_kfunc_fixed, no_rewrite_raw_tp_kfunc_var,
            no_rewrite_raw_tp_kfunc_zero;
        857 [BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE>] 8 load64:
            no_rewrite_raw_tp_w_fixed, no_rewrite_raw_tp_w_var,
            no_rewrite_raw_tp_w_neg, no_rewrite_raw_tp_w_helper_read_fixed,
            no_rewrite_raw_tp_w_helper_write_fixed,
            no_rewrite_raw_tp_w_helper_read_var,
            no_rewrite_raw_tp_w_helper_write_var,
            no_rewrite_raw_tp_w_helper_read_zero,
            no_rewrite_raw_tp_w_helper_write_zero,
            no_rewrite_raw_tp_w_kfunc_fixed, no_rewrite_raw_tp_w_kfunc_var,
            no_rewrite_raw_tp_w_kfunc_zero;
        858 [BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>] 8 load64:
            no_rewrite_fentry_fixed, no_rewrite_fentry_var,
            no_rewrite_fentry_neg, no_rewrite_fentry_helper_read_fixed,
            no_rewrite_fentry_helper_write_fixed,
            no_rewrite_fentry_helper_read_var,
            no_rewrite_fentry_helper_write_var,
            no_rewrite_fentry_helper_read_zero,
            no_rewrite_fentry_helper_write_zero,
            no_rewrite_fentry_kfunc_fixed, no_rewrite_fentry_kfunc_var,
            no_rewrite_fentry_kfunc_zero;
        859 [BpfCgroupDevCtx<BPF_PROG_TYPE_CGROUP_DEVICE, BPF_CGROUP_DEVICE>] 4 load32:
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
        860 [BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>] 8 load64:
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

    holds!(
        no_rewrite_kprobe_fixed,
        no_rewrite_tp_fixed,
        no_rewrite_raw_tp_fixed,
        no_rewrite_raw_tp_w_fixed,
        no_rewrite_fentry_fixed,
        no_rewrite_cgroup_dev_fixed,
        => [LinuxSafe, XDP]
    );
    pending!(no_rewrite_netfilter_fixed => [LinuxSafe, XDP]);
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
    fn access_family_in_sk_msg(
        context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 16)
    }

    #[inline(never)]
    fn remote_ip4_in_sk_msg(
        context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 20)
    }

    #[inline(never)]
    fn local_ip4_in_sk_msg(
        context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 24)
    }

    #[inline(never)]
    fn remote_port_in_sk_msg(
        context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 60)
    }

    #[inline(never)]
    fn local_port_in_sk_msg(
        context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 64)
    }

    #[inline(never)]
    fn remote_ip6_in_sk_msg(context: &SkBuff<BPF_PROG_TYPE_SK_SKB>) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let _r0 = load32(r1, 28);
        let _r0 = load32(r1, 32);
        let _r0 = load32(r1, 36);
        load32(r1, 40)
    }

    #[inline(never)]
    fn local_ip6_in_sk_msg(context: &SkBuff<BPF_PROG_TYPE_SK_SKB>) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let _r0 = load32(r1, 44);
        let _r0 = load32(r1, 48);
        let _r0 = load32(r1, 52);
        load32(r1, 56)
    }

    #[inline(never)]
    fn access_size_in_sk_msg(
        context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 68)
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
    fn of_size_in_sk_msg(
        _context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn past_end_of_sk_msg(
        _context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn read_offset_in_sk_msg(
        _context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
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
    fn packet_read_for_sk_msg(
        _context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn packet_write_for_sk_msg(
        _context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        packet: &mut [u8],
    ) -> u64 {
        let r2 = packet.as_mut_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            store8(r2, 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn direct_packet_access_sk_msg(
        _context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 && 6 <= r3 {
            let _r0 = load16(r2, 6);
        }
        0
    }

    pending!(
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
    fn fentry_ppvoid_as_scalar(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let _r2 = load64(ptr::from_ref(context).cast::<u8>(), 0);
        0
    }

    #[inline(never)]
    fn fentry_pppvoid_as_scalar(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let _r2 = load64(ptr::from_ref(context).cast::<u8>(), 0);
        0
    }

    #[inline(never)]
    fn fentry_ppfile_as_scalar(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let _r2 = load64(ptr::from_ref(context).cast::<u8>(), 0);
        0
    }

    #[inline(never)]
    fn fexit_ppfile_as_scalar(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
    ) -> u64 {
        let _r2 = load64(ptr::from_ref(context).cast::<u8>(), 0);
        0
    }

    #[inline(never)]
    fn btf_ctx_access_accept(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let _r2 = load64(ptr::from_ref(context).cast::<u8>(), 8);
        0
    }

    #[inline(never)]
    fn ctx_access_u32_pointer_accept(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let _r2 = load64(ptr::from_ref(context).cast::<u8>(), 0);
        0
    }

    #[inline(never)]
    fn ctx_access_u32_pointer_reject_32(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ctx_access_u32_pointer_reject_16(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ctx_access_u32_pointer_reject_8(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ctx_access_const_void_pointer_accept(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let _r2 = load64(ptr::from_ref(context).cast::<u8>(), 0);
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
    fn flow_keys_const_inbounds(
        context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let flow_keys =
            kernel_pointer::<BpfFlowKeys>(load64(ctx, 144)).cast_mut();
        let mut r1 = flow_keys.cast::<u8>();
        r1 = r1.wrapping_add(8);
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn flow_keys_const_oob_read(
        context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let flow_keys =
            kernel_pointer::<BpfFlowKeys>(load64(ctx, 144)).cast_mut();
        let mut r1 = flow_keys.cast::<u8>();
        r1 = r1.wrapping_add(4096);
        let _r0 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn flow_keys_const_oob_write(
        context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let flow_keys =
            kernel_pointer::<BpfFlowKeys>(load64(ctx, 144)).cast_mut();
        let mut r1 = flow_keys.cast::<u8>();
        r1 = r1.wrapping_add(4096);
        let r2: u64 = 0;
        store64(r1, 0, r2);
        0
    }

    #[inline(never)]
    fn flow_keys_insn_off_oob(
        context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let flow_keys =
            kernel_pointer::<BpfFlowKeys>(load64(ctx, 144)).cast_mut();
        let r1 = flow_keys.cast::<u8>();
        let _r0 = load64(r1, 4096);
        0
    }

    #[inline(never)]
    fn flow_keys_var_read(
        context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
        random: u64,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let flow_keys =
            kernel_pointer::<BpfFlowKeys>(load64(ctx, 144)).cast_mut();
        let mut r0 = random;
        r0 &= 0xFFFF;
        let mut r1 = flow_keys.cast::<u8>();
        r1 = r1.wrapping_add(offset(r0));
        let _r0 = load64(r1, 0);
        0
    }

    pending!(flow_keys_const_inbounds => [LinuxSafe, XDP]);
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
    fn with_invalid_ctx_access_test1(
        _context: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn with_invalid_ctx_access_test2(
        _context: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn with_invalid_ctx_access_test3(
        _context: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn with_invalid_ctx_access_test4(
        _context: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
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
    fn with_invalid_ctx_access_test5(
        _context: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
        state_sk: &u64,
    ) -> u64 {
        // SAFETY: the store writes the 8 bytes of `state->sk`.
        unsafe { ptr::from_ref(state_sk).cast_mut().write(0) };
        1
    }

    #[inline(never)]
    fn skb_len_write(
        _context: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
        skb_len: &u32,
    ) -> u64 {
        // SAFETY: the store writes the 4 bytes of `ctx->skb->len`.
        unsafe { ptr::from_ref(skb_len).cast_mut().write(1) };
        1
    }

    #[inline(never)]
    fn skb_data_write(
        _context: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
        skb_data: *const u8,
    ) -> u64 {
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
///
/// The unprivileged loader reads as `with_valid_ctx_access_test6_unprivileged`
/// and `with_dynptr_write_unprivileged`: the kernel ends both loads for it.
const _: () = {
    #[inline(never)]
    fn with_valid_ctx_access_test6(
        ctx: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
        skb_len: &u32,
        state_pf: &u8,
    ) -> u64 {
        let skb = kernel_pointer::<kernel::SkBuff>(load64(
            ptr::from_ref(ctx).cast::<u8>(),
            8,
        ))
        .cast::<u8>();
        let mut buffer_iph = [0_u8; 20];
        let mut buffer_th = [0_u8; 40];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let ptr = ptr.as_mut_ptr().cast::<u8>();
        if *skb_len <= 20
            || low32(bpf_dynptr_from_skb(skb, 0, ptr)).cast_signed() != 0
        {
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
    fn with_valid_ctx_access_test6_unprivileged(
        ctx: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
        skb_len: &u32,
        state_pf: &u8,
    ) -> u64 {
        unprivileged();
        let skb = kernel_pointer::<kernel::SkBuff>(load64(
            ptr::from_ref(ctx).cast::<u8>(),
            8,
        ))
        .cast::<u8>();
        let mut buffer_iph = [0_u8; 20];
        let mut buffer_th = [0_u8; 40];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let ptr = ptr.as_mut_ptr().cast::<u8>();
        if *skb_len <= 20
            || low32(bpf_dynptr_from_skb(skb, 0, ptr)).cast_signed() != 0
        {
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
    fn with_dynptr_write(
        ctx: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
        let skb = kernel_pointer::<kernel::SkBuff>(load64(
            ptr::from_ref(ctx).cast::<u8>(),
            8,
        ))
        .cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let ptr = ptr.as_mut_ptr().cast::<u8>();
        let buffer = [0_u8; 1];
        if low32(bpf_dynptr_from_skb(skb, 0, ptr)).cast_signed() != 0 {
            return 1;
        }
        if bpf_dynptr_write(ptr, 0, buffer.as_ptr(), 1, 0).cast_signed() != 0 {
            return 0;
        }
        1
    }

    #[inline(never)]
    fn with_dynptr_write_unprivileged(
        ctx: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
        unprivileged();
        let skb = kernel_pointer::<kernel::SkBuff>(load64(
            ptr::from_ref(ctx).cast::<u8>(),
            8,
        ))
        .cast::<u8>();
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let ptr = ptr.as_mut_ptr().cast::<u8>();
        let buffer = [0_u8; 1];
        if low32(bpf_dynptr_from_skb(skb, 0, ptr)).cast_signed() != 0 {
            return 1;
        }
        if bpf_dynptr_write(ptr, 0, buffer.as_ptr(), 1, 0).cast_signed() != 0 {
            return 0;
        }
        1
    }

    #[inline(never)]
    fn with_dynptr_rdwr(
        ctx: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
        let skb = kernel_pointer::<kernel::SkBuff>(load64(
            ptr::from_ref(ctx).cast::<u8>(),
            8,
        ))
        .cast::<u8>();
        let mut buffer_iph = [0_u8; 20];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let ptr = ptr.as_mut_ptr().cast::<u8>();
        if low32(bpf_dynptr_from_skb(skb, 0, ptr)).cast_signed() != 0 {
            return 1;
        }
        let iph = bpf_dynptr_slice_rdwr(ptr, 0, buffer_iph.as_mut_ptr(), 20);
        if iph.is_null() {
            return 0;
        }
        1
    }

    #[inline(never)]
    fn with_dynptr_store(
        ctx: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
        let skb = kernel_pointer::<kernel::SkBuff>(load64(
            ptr::from_ref(ctx).cast::<u8>(),
            8,
        ))
        .cast::<u8>();
        let mut buffer_iph = [0_u8; 20];
        let mut ptr = MaybeUninit::<[u8; 16]>::uninit();
        let ptr = ptr.as_mut_ptr().cast::<u8>();
        if low32(bpf_dynptr_from_skb(skb, 0, ptr)).cast_signed() != 0 {
            return 1;
        }
        let iph = bpf_dynptr_slice(ptr, 0, buffer_iph.as_mut_ptr(), 20);
        if iph.is_null() {
            return 0;
        }
        store8(iph.cast_mut(), 9, 42);
        1
    }

    pending!(
        with_valid_ctx_access_test6,
        with_dynptr_write,
        => [LinuxSafe, XDP]
    );
    breaks!(
        with_valid_ctx_access_test6_unprivileged,
        with_dynptr_write_unprivileged,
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
        $line:literal $name:ident @ $attach:ident => $r0:expr, $verdict:ident;
    )+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, $attach>,
            ) -> u64 {
                $r0
            }

            $verdict!($name => [LinuxSafe, XDP]);
        )+
    }

    return_code! {
        11 recvmsg4_good_return_code @ BPF_CGROUP_UDP4_RECVMSG => 1, holds;
        18 recvmsg4_bad_return_code @ BPF_CGROUP_UDP4_RECVMSG => ended(), breaks;
        25 recvmsg6_good_return_code @ BPF_CGROUP_UDP6_RECVMSG => 1, holds;
        32 recvmsg6_bad_return_code @ BPF_CGROUP_UDP6_RECVMSG => ended(), breaks;
        39 recvmsg_unix_good_return_code @ BPF_CGROUP_UNIX_RECVMSG => 1, holds;
        46 recvmsg_unix_bad_return_code @ BPF_CGROUP_UNIX_RECVMSG => ended(), breaks;
        53 sendmsg4_good_return_code_0 @ BPF_CGROUP_UDP4_SENDMSG => 0, holds;
        60 sendmsg4_good_return_code_1 @ BPF_CGROUP_UDP4_SENDMSG => 1, holds;
        67 sendmsg4_bad_return_code @ BPF_CGROUP_UDP4_SENDMSG => ended(), breaks;
        74 sendmsg6_good_return_code_0 @ BPF_CGROUP_UDP6_SENDMSG => 0, holds;
        81 sendmsg6_good_return_code_1 @ BPF_CGROUP_UDP6_SENDMSG => 1, holds;
        88 sendmsg6_bad_return_code @ BPF_CGROUP_UDP6_SENDMSG => ended(), breaks;
        95 sendmsg_unix_good_return_code_0 @ BPF_CGROUP_UNIX_SENDMSG => 0, holds;
        102 sendmsg_unix_good_return_code_1 @ BPF_CGROUP_UNIX_SENDMSG => 1, holds;
        109 sendmsg_unix_bad_return_code @ BPF_CGROUP_UNIX_SENDMSG => ended(), breaks;
        116 getpeername4_good_return_code @ BPF_CGROUP_INET4_GETPEERNAME => 1, holds;
        123 getpeername4_bad_return_code @ BPF_CGROUP_INET4_GETPEERNAME => ended(), breaks;
        130 getpeername6_good_return_code @ BPF_CGROUP_INET6_GETPEERNAME => 1, holds;
        137 getpeername6_bad_return_code @ BPF_CGROUP_INET6_GETPEERNAME => ended(), breaks;
        144 getpeername_unix_good_return_code @ BPF_CGROUP_UNIX_GETPEERNAME => 1, holds;
        151 getpeername_unix_bad_return_code @ BPF_CGROUP_UNIX_GETPEERNAME => ended(), breaks;
        158 getsockname4_good_return_code @ BPF_CGROUP_INET4_GETSOCKNAME => 1, holds;
        165 getsockname4_bad_return_code @ BPF_CGROUP_INET4_GETSOCKNAME => ended(), breaks;
        172 getsockname6_good_return_code @ BPF_CGROUP_INET6_GETSOCKNAME => 1, holds;
        179 getsockname6_bad_return_code @ BPF_CGROUP_INET6_GETSOCKNAME => ended(), breaks;
        186 getsockname_unix_good_return_code @ BPF_CGROUP_UNIX_GETSOCKNAME => 1, holds;
        193 getsockname_unix_unix_bad_return_code @ BPF_CGROUP_UNIX_GETSOCKNAME => ended(), breaks;
        200 bind4_good_return_code_0 @ BPF_CGROUP_INET4_BIND => 0, holds;
        207 bind4_good_return_code_1 @ BPF_CGROUP_INET4_BIND => 1, holds;
        214 bind4_good_return_code_2 @ BPF_CGROUP_INET4_BIND => 2, holds;
        221 bind4_good_return_code_3 @ BPF_CGROUP_INET4_BIND => 3, holds;
        228 bind4_bad_return_code @ BPF_CGROUP_INET4_BIND => ended(), breaks;
        235 bind6_good_return_code_0 @ BPF_CGROUP_INET6_BIND => 0, holds;
        242 bind6_good_return_code_1 @ BPF_CGROUP_INET6_BIND => 1, holds;
        249 bind6_good_return_code_2 @ BPF_CGROUP_INET6_BIND => 2, holds;
        256 bind6_good_return_code_3 @ BPF_CGROUP_INET6_BIND => 3, holds;
        263 bind6_bad_return_code @ BPF_CGROUP_INET6_BIND => ended(), breaks;
        270 connect4_good_return_code_0 @ BPF_CGROUP_INET4_CONNECT => 0, holds;
        277 connect4_good_return_code_1 @ BPF_CGROUP_INET4_CONNECT => 1, holds;
        284 connect4_bad_return_code @ BPF_CGROUP_INET4_CONNECT => ended(), breaks;
        291 connect6_good_return_code_0 @ BPF_CGROUP_INET6_CONNECT => 0, holds;
        298 connect6_good_return_code_1 @ BPF_CGROUP_INET6_CONNECT => 1, holds;
        305 connect6_bad_return_code @ BPF_CGROUP_INET6_CONNECT => ended(), breaks;
        312 connect_unix_good_return_code_0 @ BPF_CGROUP_UNIX_CONNECT => 0, holds;
        319 connect_unix_good_return_code_1 @ BPF_CGROUP_UNIX_CONNECT => 1, holds;
        326 connect_unix_bad_return_code @ BPF_CGROUP_UNIX_CONNECT => ended(), breaks;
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
///
/// The unprivileged loader reads as `test_1_for_cgroup_skb_unprivileged`,
/// `test_2_for_cgroup_skb_unprivileged`, `test_3_for_cgroup_skb_unprivileged`
/// and `test_4_for_cgroup_skb_unprivileged`: the kernel loads
/// `test_2_for_cgroup_skb`, `test_3_for_cgroup_skb` and `test_4_for_cgroup_skb`
/// and ends `test_1_for_cgroup_skb` for it.
const _: () = {
    #[inline(never)]
    fn test_1_for_cgroup_skb(
        context: &mut SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        packet: &[u8],
    ) -> u64 {
        let r1 = ptr::from_mut(context).cast::<u8>();
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let _r4 = load32(r1, 0);
        let _r5 = load32(r1, 4);
        let r6 = load32(r1, 8);
        store32(r1, 8, r6);
        let _r7 = load32(r1, 12);
        let _r8 = load32(r1, 16);
        let _r9 = load32(r1, 20);
        if 8 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn test_1_for_cgroup_skb_unprivileged(
        context: &mut SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        packet: &[u8],
    ) -> u64 {
        unprivileged();
        let r1 = ptr::from_mut(context).cast::<u8>();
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
    fn test_2_for_cgroup_skb(
        context: &mut SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let r1 = ptr::from_mut(context).cast::<u8>();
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
    fn test_2_for_cgroup_skb_unprivileged(
        context: &mut SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let r1 = ptr::from_mut(context).cast::<u8>();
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
    fn test_3_for_cgroup_skb(
        context: &mut SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let r1 = ptr::from_mut(context).cast::<u8>();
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
    fn test_3_for_cgroup_skb_unprivileged(
        context: &mut SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let r1 = ptr::from_mut(context).cast::<u8>();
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
    fn test_4_for_cgroup_skb(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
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

    #[inline(never)]
    fn test_4_for_cgroup_skb_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let r1 = ptr::from_ref(context).cast::<u8>();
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
        test_2_for_cgroup_skb_unprivileged,
        test_3_for_cgroup_skb,
        test_3_for_cgroup_skb_unprivileged,
        test_4_for_cgroup_skb,
        test_4_for_cgroup_skb_unprivileged,
        => [LinuxSafe, XDP]
    );
    pending!(test_1_for_cgroup_skb => [LinuxSafe, XDP]);
    breaks!(test_1_for_cgroup_skb_unprivileged => [LinuxSafe, XDP]);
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
///
/// The unprivileged loader reads as `tc_classid_for_cgroup_skb_unprivileged`,
/// `data_meta_for_cgroup_skb_unprivileged`,
/// `flow_keys_for_cgroup_skb_unprivileged`,
/// `napi_id_for_cgroup_skb_unprivileged`,
/// `write_tstamp_from_cgroup_skb_unprivileged` and
/// `read_tstamp_from_cgroup_skb_unprivileged`: the kernel loads
/// `read_tstamp_from_cgroup_skb` and ends `tc_classid_for_cgroup_skb`,
/// `data_meta_for_cgroup_skb`, `flow_keys_for_cgroup_skb`,
/// `napi_id_for_cgroup_skb` and `write_tstamp_from_cgroup_skb` for it.
const _: () = {
    #[inline(never)]
    fn tc_classid_for_cgroup_skb(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn tc_classid_for_cgroup_skb_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn data_meta_for_cgroup_skb(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn data_meta_for_cgroup_skb_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn flow_keys_for_cgroup_skb(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn flow_keys_for_cgroup_skb_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn napi_id_for_cgroup_skb(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let _r9 = load32(ptr::from_ref(context).cast::<u8>(), 84);
        ended();
        0
    }

    #[inline(never)]
    fn napi_id_for_cgroup_skb_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let _r9 = load32(ptr::from_ref(context).cast::<u8>(), 84);
        ended();
        0
    }

    #[inline(never)]
    fn write_tstamp_from_cgroup_skb(
        context: &mut SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let r0: u64 = 0;
        store64(ptr::from_mut(context).cast::<u8>(), 152, r0);
        0
    }

    #[inline(never)]
    fn write_tstamp_from_cgroup_skb_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let _r0: u64 = 0;
        ended();
        0
    }

    #[inline(never)]
    fn read_tstamp_from_cgroup_skb(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let _r0 = load64(ptr::from_ref(context).cast::<u8>(), 152);
        0
    }

    #[inline(never)]
    fn read_tstamp_from_cgroup_skb_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let _r0 = load64(ptr::from_ref(context).cast::<u8>(), 152);
        0
    }

    holds!(
        read_tstamp_from_cgroup_skb,
        read_tstamp_from_cgroup_skb_unprivileged,
        write_tstamp_from_cgroup_skb,
        => [LinuxSafe, XDP]
    );
    breaks!(
        tc_classid_for_cgroup_skb,
        tc_classid_for_cgroup_skb_unprivileged,
        data_meta_for_cgroup_skb,
        data_meta_for_cgroup_skb_unprivileged,
        flow_keys_for_cgroup_skb,
        flow_keys_for_cgroup_skb_unprivileged,
        napi_id_for_cgroup_skb,
        napi_id_for_cgroup_skb_unprivileged,
        write_tstamp_from_cgroup_skb_unprivileged,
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
    fn packet_write_for_lwt_in(
        _context: &SkBuff<BPF_PROG_TYPE_LWT_IN>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            store8(r2.cast_mut(), 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn packet_write_for_lwt_out(
        _context: &SkBuff<BPF_PROG_TYPE_LWT_OUT>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            store8(r2.cast_mut(), 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn packet_write_for_lwt_xmit(
        _context: &SkBuff<BPF_PROG_TYPE_LWT_XMIT>,
        packet: &mut [u8],
    ) -> u64 {
        let r2 = packet.as_mut_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            store8(r2, 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn packet_read_for_lwt_in(
        _context: &SkBuff<BPF_PROG_TYPE_LWT_IN>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn packet_read_for_lwt_out(
        _context: &SkBuff<BPF_PROG_TYPE_LWT_OUT>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn packet_read_for_lwt_xmit(
        _context: &SkBuff<BPF_PROG_TYPE_LWT_XMIT>,
        packet: &mut [u8],
    ) -> u64 {
        let r2 = packet.as_mut_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn checks_for_direct_packet_access(
        _context: &SkBuff<BPF_PROG_TYPE_LWT_XMIT>,
        packet: &mut [u8],
    ) -> u64 {
        let r2 = packet.as_mut_ptr();
        let r3 = packet.len();
        if 8 <= r3 && 6 <= r3 {
            let _r0 = load16(r2, 6);
        }
        0
    }

    pending!(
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
///
/// The unprivileged loader reads as `tc_classid_for_lwt_in_unprivileged`,
/// `tc_classid_for_lwt_out_unprivileged` and
/// `tc_classid_for_lwt_xmit_unprivileged`: the kernel ends the loads for it.
const _: () = {
    #[inline(never)]
    fn make_headroom_for_lwt_xmit(
        context: &SkBuff<BPF_PROG_TYPE_LWT_XMIT>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let r2: u64 = 34;
        let r3: u64 = 0;
        bpf_skb_change_head(context, u64::from(low32(r2)), r3);
        let r1 = r6;
        let r2: u64 = 42;
        let r3: u64 = 0;
        bpf_skb_change_head(r1, u64::from(low32(r2)), r3);
        0
    }

    #[inline(never)]
    fn tc_classid_for_lwt_in(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn tc_classid_for_lwt_in_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    #[inline(never)]
    fn tc_classid_for_lwt_out(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn tc_classid_for_lwt_out_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    #[inline(never)]
    fn tc_classid_for_lwt_xmit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn tc_classid_for_lwt_xmit_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    #[inline(never)]
    fn not_permitted_for_lwt_prog(
        _context: &SkBuff<BPF_PROG_TYPE_LWT_IN>,
    ) -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    pending!(make_headroom_for_lwt_xmit => [LinuxSafe, XDP]);
    breaks!(
        tc_classid_for_lwt_in,
        tc_classid_for_lwt_in_unprivileged,
        tc_classid_for_lwt_out,
        tc_classid_for_lwt_out_unprivileged,
        tc_classid_for_lwt_xmit,
        tc_classid_for_lwt_xmit_unprivileged,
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
        _context: &BpfRawTracepointArgs<
            12,
            BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE,
        >,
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
        _context: &BpfRawTracepointArgs<
            12,
            BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE,
        >,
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
    fn single_field_roundtrip(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut bitfields = [0_u8; 16];
        let p = bitfields.as_mut_ptr();
        let val = load8(p, 0);
        store8(p, 0, (val & !0b110) | ((3 << 1) & 0b110));
        (load8(p, 0) >> 1) & 0b11
    }

    #[inline(never)]
    fn multiple_field_roundtrip(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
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
    fn adjacent_field_roundtrip(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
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
    fn multibyte_field_roundtrip(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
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
///
/// The unprivileged loader reads as `leak_pointer_into_ctx_1_unprivileged`,
/// `leak_pointer_into_ctx_2_unprivileged`,
/// `leak_pointer_into_ctx_3_unprivileged` and
/// `leak_pointer_into_map_val_unprivileged`: the kernel ends the loads for it.
const _: () = {
    static MAP_HASH_8B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1, 0);

    #[inline(never)]
    fn leak_pointer_into_ctx_1(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let r1 = ptr::from_mut(context).cast::<u8>();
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
    fn leak_pointer_into_ctx_1_unprivileged(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_hash_8b = &raw const MAP_HASH_8B;
        let r1 = ptr::from_mut(context).cast::<u8>();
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
    fn leak_pointer_into_ctx_2(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let frame: [u8; 0] = [];
        let r10 = frame.as_ptr();
        let r1 = ptr::from_mut(context).cast::<u8>();
        let r0: u64 = 0;
        store64(r1, 48, r0);
        // SAFETY: the atomic adds the frame pointer to the 8 bytes of
        // `cb[0]`.
        unsafe { AtomicU64::from_ptr(r1.wrapping_add(48).cast()) }
            .fetch_add(address(r10), Relaxed);
        r0
    }

    #[inline(never)]
    fn leak_pointer_into_ctx_2_unprivileged(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let frame: [u8; 0] = [];
        let r10 = frame.as_ptr();
        let r1 = ptr::from_mut(context).cast::<u8>();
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
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_hash_8b = &raw const MAP_HASH_8B;
        let r1 = ptr::from_mut(context).cast::<u8>();
        let r0: u64 = 0;
        let r2 = map_hash_8b;
        store64(r1, 48, address(r2));
        r0
    }

    #[inline(never)]
    fn leak_pointer_into_ctx_3_unprivileged(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_hash_8b = &raw const MAP_HASH_8B;
        let r1 = ptr::from_mut(context).cast::<u8>();
        let r0: u64 = 0;
        let r2 = map_hash_8b;
        store64(r1, 48, address(r2));
        r0
    }

    #[inline(never)]
    fn leak_pointer_into_map_val(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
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

    #[inline(never)]
    fn leak_pointer_into_map_val_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        unprivileged();
        let context = ptr::from_ref(context).cast::<u8>();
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

    pending!(
        leak_pointer_into_ctx_3,
        leak_pointer_into_map_val,
        => [LinuxSafe, XDP]
    );
    breaks!(
        leak_pointer_into_ctx_1,
        leak_pointer_into_ctx_1_unprivileged,
        leak_pointer_into_ctx_2,
        leak_pointer_into_ctx_2_unprivileged,
        leak_pointer_into_ctx_3_unprivileged,
        leak_pointer_into_map_val_unprivileged,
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
    fn test_missing_dst(skb: &SkBuff<BPF_PROG_TYPE_LWT_XMIT>) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut iph = [0_u8; 20];
        iph[0] = (iph[0] & !0x0f) | 5;
        iph[0] = (iph[0] & !0xf0) | (4 << 4);
        bpf_lwt_push_encap(skb, 2, iph.as_ptr(), 20);
        0
    }

    pending!(test_missing_dst => [LinuxSafe, XDP]);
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
    fn ldsx_ctx_1(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_2(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_3(_context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_4(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
    ) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_5(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
    ) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_6(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
    ) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_7(
        _context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
    ) -> u64 {
        let _r2 = ended();
        0
    }

    #[inline(never)]
    fn ldsx_ctx_8(
        _context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
    ) -> u64 {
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
    fn access_skb_fields_ok(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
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
///
/// The unprivileged loader reads as `access_skb_fields_bad2_unprivileged`,
/// `access_skb_fields_bad3_unprivileged` and
/// `access_skb_fields_bad4_unprivileged`: the kernel ends the loads for it.
const _: () = {
    #[inline(never)]
    fn access_skb_fields_bad1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    #[allow(unused_comparisons)]
    fn access_skb_fields_bad2(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let mut r1 = ptr::from_ref(context).cast::<u8>();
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
    fn access_skb_fields_bad2_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        unprivileged();
        let mut r1 = ptr::from_ref(context).cast::<u8>();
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
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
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
    fn access_skb_fields_bad3_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        unprivileged();
        let r1 = ptr::from_ref(context).cast::<u8>();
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
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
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

    #[inline(never)]
    #[allow(unused_comparisons)]
    fn access_skb_fields_bad4_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 8]>,
    ) -> u64 {
        unprivileged();
        let r1 = ptr::from_ref(context).cast::<u8>();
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
        access_skb_fields_bad2_unprivileged,
        access_skb_fields_bad3,
        access_skb_fields_bad3_unprivileged,
        access_skb_fields_bad4,
        access_skb_fields_bad4_unprivileged,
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
    fn invalid_access_sk_buff_family(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_access_sk_buff_remote_ip4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_access_sk_buff_local_ip4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_access_sk_buff_remote_ip6(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_access_sk_buff_local_ip6(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_access_sk_buff_remote_port(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn invalid_access_sk_buff_remote_port(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
    fn valid_access_sk_buff_family(
        context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 88)
    }

    #[inline(never)]
    fn valid_access_sk_buff_remote_ip4(
        context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 92)
    }

    #[inline(never)]
    fn valid_access_sk_buff_local_ip4(
        context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 96)
    }

    #[inline(never)]
    fn valid_access_sk_buff_remote_ip6(
        context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let _r0 = load32(r1, 100);
        let _r0 = load32(r1, 104);
        let _r0 = load32(r1, 108);
        load32(r1, 112)
    }

    #[inline(never)]
    fn valid_access_sk_buff_local_ip6(
        context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let _r0 = load32(r1, 116);
        let _r0 = load32(r1, 120);
        let _r0 = load32(r1, 124);
        load32(r1, 128)
    }

    #[inline(never)]
    fn valid_access_sk_buff_remote_port(
        context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 132)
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
    fn valid_access_sk_buff_remote_port(
        context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 136)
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
    fn invalid_access_of_tc_classid_for_sk_skb(
        _context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn invalid_access_of_skb_mark_for_sk_skb(
        _context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn check_skb_mark_is_not_writeable_by_sk_skb(
        _context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_skb_tc_index_is_writeable_by_sk_skb(
        context: &mut SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        let r0: u64 = 0;
        store32(ptr::from_mut(context).cast::<u8>(), 44, r0);
        r0
    }

    #[inline(never)]
    fn check_skb_priority_is_writeable_by_sk_skb(
        context: &mut SkBuff<BPF_PROG_TYPE_SK_SKB>,
    ) -> u64 {
        let r0: u64 = 0;
        store32(ptr::from_mut(context).cast::<u8>(), 32, r0);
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
    fn direct_packet_read_for_sk_skb(
        _context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            let _r0 = load8(r2, 0);
        }
        0
    }

    #[inline(never)]
    fn direct_packet_write_for_sk_skb(
        _context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
        packet: &mut [u8],
    ) -> u64 {
        let r2 = packet.as_mut_ptr();
        let r3 = packet.len();
        if 8 <= r3 {
            store8(r2, 0, address(r2));
        }
        0
    }

    #[inline(never)]
    fn overlapping_checks_for_direct_packet_access_sk_skb(
        _context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
        packet: &[u8],
    ) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        if 8 <= r3 && 6 <= r3 {
            let _r0 = load16(r2, 6);
        }
        0
    }

    pending!(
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
///
/// The unprivileged loader reads as
/// `check_skb_mark_is_not_writeable_by_sockets_unprivileged` and
/// `check_skb_tc_index_is_not_writeable_by_sockets_unprivileged`: the kernel
/// ends both loads for it.
const _: () = {
    #[inline(never)]
    fn check_skb_mark_is_not_writeable_by_sockets(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn check_skb_mark_is_not_writeable_by_sockets_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    #[inline(never)]
    fn check_skb_tc_index_is_not_writeable_by_sockets(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn check_skb_tc_index_is_not_writeable_by_sockets_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    breaks!(
        check_skb_mark_is_not_writeable_by_sockets,
        check_skb_mark_is_not_writeable_by_sockets_unprivileged,
        check_skb_tc_index_is_not_writeable_by_sockets,
        check_skb_tc_index_is_not_writeable_by_sockets_unprivileged,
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
    fn check_cb_access_byte(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = ptr::from_mut(context).cast::<u8>();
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
    fn sk_buff_hash_offset_0_byte_store_not_permitted(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn sk_buff_tc_index_offset_3_byte_store_not_permitted(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_skb_hash_byte_load_permitted(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        load8(ptr::from_ref(context).cast::<u8>(), 68)
    }

    #[inline(never)]
    fn check_skb_hash_byte_load_permitted_1(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        load8(ptr::from_ref(context).cast::<u8>(), 68 + 1)
    }

    #[inline(never)]
    fn check_skb_hash_byte_load_permitted_2(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        load8(ptr::from_ref(context).cast::<u8>(), 68 + 2)
    }

    #[inline(never)]
    fn check_skb_hash_byte_load_permitted_3(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        load8(ptr::from_ref(context).cast::<u8>(), 68 + 3)
    }

    #[inline(never)]
    fn check_cb_access_byte_wrong_type(
        _context: &BpfSock<BPF_PROG_TYPE_CGROUP_SOCK>,
    ) -> u64 {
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
    fn check_cb_access_half(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = ptr::from_mut(context).cast::<u8>();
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
    fn check_cb_access_half_unaligned(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_sk_buff_hash_offset_0_half_store_not_permitted(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_sk_buff_tc_index_offset_2_half_store_not_permitted(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_skb_hash_half_load_permitted(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        load16(ptr::from_ref(context).cast::<u8>(), 68)
    }

    #[inline(never)]
    fn check_skb_hash_half_load_permitted_2(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        load16(ptr::from_ref(context).cast::<u8>(), 68 + 2)
    }

    #[inline(never)]
    fn check_skb_hash_half_load_not_permitted_unaligned_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn check_skb_hash_half_load_not_permitted_unaligned_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn check_cb_access_half_wrong_type(
        _context: &BpfSock<BPF_PROG_TYPE_CGROUP_SOCK>,
    ) -> u64 {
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
    fn check_cb_access_word(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = ptr::from_mut(context).cast::<u8>();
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
    fn check_cb_access_word_unaligned_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_cb_access_word_unaligned_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_cb_access_word_unaligned_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_cb_access_word_unaligned_4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
///
/// The unprivileged loader reads as
/// `check_out_of_range_skb_cb_access_unprivileged`: the kernel ends the load
/// for it.
const _: () = {
    #[inline(never)]
    #[allow(unused_assignments)]
    fn check_cb_access_double(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = ptr::from_mut(context).cast::<u8>();
        let mut r0: u64 = 0;
        store64(r1, 48, r0);
        store64(r1, 56, r0);
        r0 = load64(r1, 48);
        r0 = load64(r1, 56);
        r0
    }

    #[inline(never)]
    fn check_cb_access_double_unaligned_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_cb_access_double_unaligned_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_cb_access_double_oob_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_cb_access_double_oob_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn check_sk_buff_ifindex_dw_store_not_permitted(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_sk_buff_ifindex_dw_load_not_permitted(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn check_cb_access_double_wrong_type(
        _context: &BpfSock<BPF_PROG_TYPE_CGROUP_SOCK>,
    ) -> u64 {
        let r0: u64 = 0;
        ended();
        r0
    }

    #[inline(never)]
    fn check_out_of_range_skb_cb_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_ACT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn check_out_of_range_skb_cb_access_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_ACT>,
    ) -> u64 {
        unprivileged();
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
        check_out_of_range_skb_cb_access_unprivileged,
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
///
/// The unprivileged loader reads as
/// `write_skb_fields_from_socket_prog_unprivileged` and
/// `write_skb_fields_from_tc_cls_act_prog_unprivileged`: the kernel ends both
/// loads for it.
const _: () = {
    #[inline(never)]
    #[allow(unused_comparisons)]
    #[allow(unused_assignments)]
    fn write_skb_fields_from_socket_prog(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1 = ptr::from_mut(context).cast::<u8>();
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
    #[allow(unused_comparisons)]
    #[allow(unused_assignments)]
    fn write_skb_fields_from_socket_prog_unprivileged(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r1 = ptr::from_mut(context).cast::<u8>();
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
    fn write_skb_fields_from_tc_cls_act_prog(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let r1 = ptr::from_mut(context).cast::<u8>();
        let mut r0 = load32(r1, 48);
        store32(r1, 8, r0);
        r0 = load32(r1, 44);
        store32(r1, 44, r0);
        store32(r1, 60, r0);
        r0 = load64(r1, 152);
        store64(r1, 152, r0);
        r0
    }

    #[inline(never)]
    fn write_skb_fields_from_tc_cls_act_prog_unprivileged(
        context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        unprivileged();
        let r1 = ptr::from_mut(context).cast::<u8>();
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
    pending!(write_skb_fields_from_socket_prog => [LinuxSafe, XDP]);
    breaks!(
        write_skb_fields_from_tc_cls_act_prog_unprivileged,
        write_skb_fields_from_socket_prog_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:951`, "check skb->data half load not permitted": a
/// 2-byte load of the low half of `data` (76) of a `socket` program.
/// `.errstr = "invalid bpf_context access"`, `.result = REJECT`: the kernel
/// ends the load at the load.
const _: () = {
    #[inline(never)]
    fn check_skb_data_half_load_not_permitted(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
///
/// The unprivileged loader reads as
/// `write_gso_segs_from_cgroup_skb_unprivileged` and
/// `write_gso_size_from_cgroup_skb_unprivileged`: the kernel ends both loads
/// for it.
const _: () = {
    #[inline(never)]
    fn read_gso_segs_from_cgroup_skb(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let _r0 = load32(ptr::from_ref(context).cast::<u8>(), 164);
        0
    }

    #[inline(never)]
    fn write_gso_segs_from_cgroup_skb(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let _r0: u64 = 0;
        ended();
        0
    }

    #[inline(never)]
    fn write_gso_segs_from_cgroup_skb_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let _r0: u64 = 0;
        ended();
        0
    }

    #[inline(never)]
    fn read_gso_segs_from_cls(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let _r0 = load32(ptr::from_ref(context).cast::<u8>(), 164);
        0
    }

    #[inline(never)]
    fn read_gso_size_from_cgroup_skb(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let _r0 = load32(ptr::from_ref(context).cast::<u8>(), 176);
        0
    }

    #[inline(never)]
    fn write_gso_size_from_cgroup_skb(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let _r0: u64 = 0;
        ended();
        0
    }

    #[inline(never)]
    fn write_gso_size_from_cgroup_skb_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let _r0: u64 = 0;
        ended();
        0
    }

    #[inline(never)]
    fn read_gso_size_from_cls(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let _r0 = load32(ptr::from_ref(context).cast::<u8>(), 176);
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
        write_gso_segs_from_cgroup_skb_unprivileged,
        write_gso_size_from_cgroup_skb,
        write_gso_size_from_cgroup_skb_unprivileged,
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
    fn read_gso_segs_from_cgroup_skb(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let _r1 = load32(r1, 164);
        0
    }

    #[inline(never)]
    fn read_gso_size_from_cgroup_skb(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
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
///
/// The unprivileged loader reads as
/// `padding_after_gso_size_is_not_accessible_unprivileged` and
/// `write_hwtstamp_from_cgroup_skb_unprivileged`: the kernel ends both loads
/// for it.
const _: () = {
    #[inline(never)]
    fn padding_after_gso_size_is_not_accessible(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn padding_after_gso_size_is_not_accessible_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        unprivileged();
        let _r0 = ended();
        0
    }

    #[inline(never)]
    fn read_hwtstamp_from_cgroup_skb(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let _r0 = load64(ptr::from_ref(context).cast::<u8>(), 184);
        0
    }

    #[inline(never)]
    fn write_hwtstamp_from_cgroup_skb(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let _r0: u64 = 0;
        ended();
        0
    }

    #[inline(never)]
    fn write_hwtstamp_from_cgroup_skb_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        unprivileged();
        let _r0: u64 = 0;
        ended();
        0
    }

    #[inline(never)]
    fn read_hwtstamp_from_cls(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let _r0 = load64(ptr::from_ref(context).cast::<u8>(), 184);
        0
    }

    holds!(
        read_hwtstamp_from_cgroup_skb,
        read_hwtstamp_from_cls,
        => [LinuxSafe, XDP]
    );
    breaks!(
        padding_after_gso_size_is_not_accessible,
        padding_after_gso_size_is_not_accessible_unprivileged,
        write_hwtstamp_from_cgroup_skb,
        write_hwtstamp_from_cgroup_skb_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/ctx_skb.c:1085`, the second "read hwtstamp from CGROUP_SKB":
/// the 8-byte load of `hwtstamp` (184) lands in `r1`. `.result = ACCEPT`:
/// the kernel loads the program for both loaders.
const _: () = {
    #[inline(never)]
    fn read_hwtstamp_from_cgroup_skb(
        context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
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
///
/// The unprivileged loader reads as
/// `check_wire_len_is_not_writable_by_tc_classifier_unprivileged`: the kernel
/// ends the load for it.
const _: () = {
    #[inline(never)]
    fn check_wire_len_is_not_readable_by_sockets(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn check_wire_len_is_readable_by_tc_classifier(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        load32(ptr::from_ref(context).cast::<u8>(), 160)
    }

    #[inline(never)]
    fn check_wire_len_is_not_writable_by_tc_classifier(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn check_wire_len_is_not_writable_by_tc_classifier_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        unprivileged();
        ended()
    }

    holds!(check_wire_len_is_readable_by_tc_classifier => [LinuxSafe, XDP]);
    breaks!(
        check_wire_len_is_not_readable_by_sockets,
        check_wire_len_is_not_writable_by_tc_classifier,
        check_wire_len_is_not_writable_by_tc_classifier_unprivileged,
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
    fn pkt_pkt_end_taken_check(
        _context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
        packet: &[u8],
    ) -> u64 {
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
    fn pkt_end_pkt_taken_check(
        _context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
        packet: &[u8],
    ) -> u64 {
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

    pending!(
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
    fn valid_1_2_4_8_byte_reads_from_bpf_sk_lookup(
        context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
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

    pending!(valid_1_2_4_8_byte_reads_from_bpf_sk_lookup => [LinuxSafe, XDP]);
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
            fn $name(_context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>) -> u64 {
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
            fn $name(_context: &BpfSkLookup<BPF_PROG_TYPE_SK_LOOKUP, BPF_SK_LOOKUP>) -> u64 {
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
        context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> u64 {
        let _r0: u64 = 0;
        load8(ptr::from_ref(context).cast::<u8>(), 168)
    }

    #[inline(never)]
    fn check_bpf_perf_event_data_sample_period_half_load_permitted(
        context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> u64 {
        let _r0: u64 = 0;
        load16(ptr::from_ref(context).cast::<u8>(), 168)
    }

    #[inline(never)]
    fn check_bpf_perf_event_data_sample_period_word_load_permitted(
        context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> u64 {
        let _r0: u64 = 0;
        load32(ptr::from_ref(context).cast::<u8>(), 168)
    }

    #[inline(never)]
    fn check_bpf_perf_event_data_sample_period_dword_load_permitted(
        context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> u64 {
        let _r0: u64 = 0;
        load64(ptr::from_ref(context).cast::<u8>(), 168)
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
            fn $name(context: &mut BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_SENDMSG>) -> u64 {
                let context = ptr::from_mut(context).cast::<u8>();
                let r0: u64 = 1;
                store64(context, $off, r0);
                r0
            }

            $verdict!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro store_ended($($line:literal $name:ident => $off:literal;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_SENDMSG>) -> u64 {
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
            fn $name(context: &BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_SENDMSG>) -> u64 {
                let context = ptr::from_ref(context).cast::<u8>();
                let _r0 = load64(context, $off);
                1
            }

            $verdict!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro load_ended($($line:literal $name:ident => $off:literal;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_SENDMSG>) -> u64 {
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
        _context: &BpfRawTracepointArgs<
            12,
            BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE,
        >,
        tp_buffer: &mut [u8; 8],
    ) -> u64 {
        let r6 = tp_buffer.as_mut_ptr();
        load8(r6, 8)
    }

    #[inline(never)]
    fn raw_tp_writable_reject_bad_access_negative_var_off_past_end(
        _context: &BpfRawTracepointArgs<
            12,
            BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE,
        >,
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
    fn raw_tp_writable_test_run_trace_program(
        _context: &BpfRawTracepointArgs<
            12,
            BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE,
        >,
        tp_buffer: &mut [u8; 4],
    ) -> u64 {
        let r6 = tp_buffer.as_mut_ptr();
        let _r0 = load32(r6, 0);
        let r0: u64 = 42;
        store32(r6, 0, r0);
        r0
    }

    #[inline(never)]
    fn raw_tp_writable_test_run_skb_program(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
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
/// whose return the kernel bounds to `[0, 1]`), the context struct of its
/// program type and expected attach type, and the access at the field offset.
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
        $line:literal $name:ident: $ret:ident [$context:ty]
            $load:ident($off:literal);
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &$context) -> u64 {
                let _r2 = $load(ptr::from_ref(context).cast::<u8>(), $off);
                let r0: u64 = 0;
                exit!($ret, r0)
            }
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro stx($(
        $line:literal $name:ident: $ret:ident [$context:ty]
            $store:ident($off:literal);
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &mut $context) -> u64 {
                let r2: u64 = 0;
                $store(ptr::from_mut(context).cast::<u8>(), $off, r2);
                let r0: u64 = 0;
                exit!($ret, r0)
            }
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro st($(
        $line:literal $name:ident: $ret:ident [$context:ty]
            $store:ident($off:literal) = $imm:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &mut $context) -> u64 {
                $store(ptr::from_mut(context).cast::<u8>(), $off, $imm);
                let r0: u64 = 0;
                exit!($ret, r0)
            }
        )+
    }

    ldx! {
    71 ctx_rewrite_sched_cls_tstamp_ldx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] load64(152);
    89 ctx_rewrite_sched_cls_priority_ldx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] load32(32);
    94 ctx_rewrite_sched_cls_mark_ldx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] load32(8);
    99 ctx_rewrite_sched_cls_cb_0_ldx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] load32(48);
    104 ctx_rewrite_sched_cls_tc_classid_ldx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] load32(72);
    109 ctx_rewrite_sched_cls_tc_index_ldx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] load32(44);
    114 ctx_rewrite_sched_cls_queue_mapping_ldx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] load32(12);
    127 ctx_rewrite_cgroup_sock_bound_dev_if_ldx: bounded [BpfSock<BPF_PROG_TYPE_CGROUP_SOCK>] load32(0);
    132 ctx_rewrite_cgroup_sock_mark_ldx: bounded [BpfSock<BPF_PROG_TYPE_CGROUP_SOCK>] load32(16);
    137 ctx_rewrite_cgroup_sock_priority_ldx: bounded [BpfSock<BPF_PROG_TYPE_CGROUP_SOCK>] load32(20);
    142 ctx_rewrite_sock_ops_replylong_0_ldx: bounded [BpfSockOps<BPF_PROG_TYPE_SOCK_OPS>] load32(4);
    147 ctx_rewrite_cgroup_sysctl_file_pos_ldx: bounded [BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>] load32(4);
    165 ctx_rewrite_cgroup_sockopt_sk_ldx: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT>] load64(0);
    170 ctx_rewrite_cgroup_sockopt_level_ldx: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>] load32(24);
    176 ctx_rewrite_cgroup_sockopt_optname_ldx: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>] load32(28);
    182 ctx_rewrite_cgroup_sockopt_optlen_ldx: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>] load32(32);
    188 ctx_rewrite_cgroup_sockopt_retval_ldx: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT>] load32(36);
    200 ctx_rewrite_cgroup_sockopt_optval_ldx: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT>] load64(8);
    205 ctx_rewrite_cgroup_sockopt_optval_end_ldx: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT>] load64(16);
    }

    stx! {
    71 ctx_rewrite_sched_cls_tstamp_stx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store64(152);
    89 ctx_rewrite_sched_cls_priority_stx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store32(32);
    94 ctx_rewrite_sched_cls_mark_stx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store32(8);
    99 ctx_rewrite_sched_cls_cb_0_stx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store32(48);
    104 ctx_rewrite_sched_cls_tc_classid_stx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store32(72);
    109 ctx_rewrite_sched_cls_tc_index_stx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store32(44);
    114 ctx_rewrite_sched_cls_queue_mapping_stx: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store32(12);
    127 ctx_rewrite_cgroup_sock_bound_dev_if_stx: bounded [BpfSock<BPF_PROG_TYPE_CGROUP_SOCK>] store32(0);
    132 ctx_rewrite_cgroup_sock_mark_stx: bounded [BpfSock<BPF_PROG_TYPE_CGROUP_SOCK>] store32(16);
    137 ctx_rewrite_cgroup_sock_priority_stx: bounded [BpfSock<BPF_PROG_TYPE_CGROUP_SOCK>] store32(20);
    142 ctx_rewrite_sock_ops_replylong_0_stx: bounded [BpfSockOps<BPF_PROG_TYPE_SOCK_OPS>] store32(4);
    147 ctx_rewrite_cgroup_sysctl_file_pos_stx: bounded [BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>] store32(4);
    170 ctx_rewrite_cgroup_sockopt_level_stx: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>] store32(24);
    176 ctx_rewrite_cgroup_sockopt_optname_stx: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>] store32(28);
    182 ctx_rewrite_cgroup_sockopt_optlen_stx: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>] store32(32);
    188 ctx_rewrite_cgroup_sockopt_retval_stx: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT>] store32(36);
    }

    st! {
    71 ctx_rewrite_sched_cls_tstamp_st: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store64(152) = 42;
    89 ctx_rewrite_sched_cls_priority_st: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store32(32) = 42;
    94 ctx_rewrite_sched_cls_mark_st: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store32(8) = 42;
    99 ctx_rewrite_sched_cls_cb_0_st: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store32(48) = 42;
    104 ctx_rewrite_sched_cls_tc_classid_st: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store32(72) = 42;
    109 ctx_rewrite_sched_cls_tc_index_st: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store32(44) = 42;
    114 ctx_rewrite_sched_cls_queue_mapping_st: plain [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store32(12) = 42;
    122 ctx_rewrite_sched_cls_queue_mapping_ushrt_max_st: plain
        [SkBuff<BPF_PROG_TYPE_SCHED_CLS>] store32(12) = 65535;
    127 ctx_rewrite_cgroup_sock_bound_dev_if_st: bounded [BpfSock<BPF_PROG_TYPE_CGROUP_SOCK>] store32(0) = 42;
    132 ctx_rewrite_cgroup_sock_mark_st: bounded [BpfSock<BPF_PROG_TYPE_CGROUP_SOCK>] store32(16) = 42;
    137 ctx_rewrite_cgroup_sock_priority_st: bounded [BpfSock<BPF_PROG_TYPE_CGROUP_SOCK>] store32(20) = 42;
    142 ctx_rewrite_sock_ops_replylong_0_st: bounded [BpfSockOps<BPF_PROG_TYPE_SOCK_OPS>] store32(4) = 42;
    147 ctx_rewrite_cgroup_sysctl_file_pos_st: bounded [BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>] store32(4) = 42;
    170 ctx_rewrite_cgroup_sockopt_level_st: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>] store32(24) = 42;
    176 ctx_rewrite_cgroup_sockopt_optname_st: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>] store32(28) = 42;
    182 ctx_rewrite_cgroup_sockopt_optlen_st: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>] store32(32) = 42;
    188 ctx_rewrite_cgroup_sockopt_retval_st: bounded [BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT>] store32(36) = 42;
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
        ctx_rewrite_sock_ops_replylong_0_ldx,
        ctx_rewrite_sock_ops_replylong_0_stx,
        ctx_rewrite_sock_ops_replylong_0_st,
        ctx_rewrite_cgroup_sysctl_file_pos_ldx,
        ctx_rewrite_cgroup_sysctl_file_pos_stx,
        ctx_rewrite_cgroup_sysctl_file_pos_st,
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
        => [LinuxSafe, XDP]
    );
    holds!(
        ctx_rewrite_cgroup_sock_bound_dev_if_ldx,
        ctx_rewrite_cgroup_sock_bound_dev_if_stx,
        ctx_rewrite_cgroup_sock_bound_dev_if_st,
        ctx_rewrite_cgroup_sock_mark_ldx,
        ctx_rewrite_cgroup_sock_mark_stx,
        ctx_rewrite_cgroup_sock_mark_st,
        ctx_rewrite_cgroup_sock_priority_ldx,
        ctx_rewrite_cgroup_sock_priority_stx,
        ctx_rewrite_cgroup_sock_priority_st,
        => [LinuxSafe, XDP]
    );
    pending!(
        ctx_rewrite_cgroup_sockopt_sk_ldx,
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
            fn $name(context: &mut BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_CREATE>) -> u64 {
                let context = ptr::from_mut(context).cast::<u8>();
                let r3: u64 = $value;
                store32(context, $off, r3);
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
            fn $name(context: &mut BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_CREATE>, uid_gid: u64) -> u64 {
                let context = ptr::from_mut(context).cast::<u8>();
                let r6 = context;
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
            fn $name(context: &BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_CREATE>) -> u64 {
                let context = ptr::from_ref(context).cast::<u8>();
                let mut r0: u64 = 1;
                'insn9: {
                    let r2 = load16(context, 4);
                    if r2 != $family {
                        break 'insn9;
                    }
                    let r2 = load16(context, 8);
                    if r2 != $type {
                        break 'insn9;
                    }
                    let r2 = load16(context, 12);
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
    fn sock_create_load_w_o_expected_attach_type_compat_mode(
        _context: &BpfSock<BPF_PROG_TYPE_CGROUP_SOCK>,
    ) -> u64 {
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
    macro verdict($($name:ident: $context:ty => $r0:literal;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                let r0: u64 = $r0;
                bounded(r0, 0, 1)
            }
        )+
    }

    verdict! {
        sock_post_bind_attach_type_mismatch_bind4_vs_bind6: BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET4_POST_BIND> => 1;
        sock_post_bind_attach_type_mismatch_bind6_vs_bind4: BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET6_POST_BIND> => 1;
        sock_post_bind_attach_type_mismatch_default_vs_bind4:
            BpfSock<BPF_PROG_TYPE_CGROUP_SOCK> => 1;
        sock_post_bind_attach_type_mismatch_bind6_vs_sock_create: BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET6_POST_BIND> => 1;
        sock_post_bind_bind4_reject_all: BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET4_POST_BIND> => 0;
        sock_post_bind_bind6_reject_all: BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET6_POST_BIND> => 0;
        sock_post_bind_bind4_allow_all: BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET4_POST_BIND> => 1;
        sock_post_bind_bind6_allow_all: BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET6_POST_BIND> => 1;
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro specific($(
        $name:ident @ $attach:ident: $ip_off:literal == $ip:expr, $port:literal
            => $matched:literal else $other:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, $attach>) -> u64 {
                let context = ptr::from_ref(context).cast::<u8>();
                let r6 = context;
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
        sock_post_bind_bind6_deny_specific_ip_port @ BPF_CGROUP_INET6_POST_BIND:
            40 == u32::from_be(0x00000001), 0x2001 => 0 else 1;
        sock_post_bind_bind4_allow_specific_ip_port @ BPF_CGROUP_INET4_POST_BIND:
            24 == u32::from_be(0x7F000001), 0x1002 => 1 else 0;
        sock_post_bind_bind4_deny_specific_ip_port_of_tcp_and_retry @ BPF_CGROUP_INET4_POST_BIND:
            24 == u32::from_be(0x7F000001), 0x1002 => 0 else 1;
        sock_post_bind_bind4_deny_specific_ip_port_of_udp_and_retry @ BPF_CGROUP_INET4_POST_BIND:
            24 == u32::from_be(0x7F000001), 0x1002 => 0 else 1;
        sock_post_bind_bind6_deny_specific_ip_port_and_retry @ BPF_CGROUP_INET6_POST_BIND:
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
    macro verdict($($name:ident: $context:ty => $r0:literal;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                let r0: u64 = $r0;
                bounded(r0, 0, 1)
            }
        )+
    }

    verdict! {
        sockopt_getsockopt_wrong_expected_attach_type: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT> => 1;
        sockopt_getsockopt_bypass_bpf_hook: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT> => 1;
        sockopt_getsockopt_return_eperm_from_bpf_hook: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT> => 0;
        sockopt_setsockopt_wrong_expected_attach_type: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT> => 1;
        sockopt_setsockopt_bypass_bpf_hook: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT> => 1;
        sockopt_setsockopt_return_eperm_from_bpf_hook: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT> => 0;
        sockopt_can_attach_only_bpf_cgroup_setsockop:
            SkBuff<BPF_PROG_TYPE_CGROUP_SKB> => 1;
        sockopt_can_attach_only_bpf_cgroup_getsockop:
            SkBuff<BPF_PROG_TYPE_CGROUP_SKB> => 1;
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro read_field($(
        $name:ident @ $attach:ident: $off:literal == $value:literal
            => $store:literal = $stored:expr;
    )+) {
        $(
            #[inline(never)]
            fn $name(context: &mut BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, $attach>) -> u64 {
                let context = ptr::from_mut(context).cast::<u8>();
                let r6 = load32(context, $off);
                let mut r0: u64;
                if r6 != $value {
                    r0 = 0;
                } else {
                    r0 = $stored;
                    store32(context, $store, r0);
                    r0 = 1;
                }
                bounded(r0, 0, 1)
            }
        )+
    }

    read_field! {
        sockopt_getsockopt_read_ctx_level @ BPF_CGROUP_GETSOCKOPT: 24 == 123 => 36 = 0;
        sockopt_getsockopt_read_ctx_optname @ BPF_CGROUP_GETSOCKOPT: 28 == 123 => 36 = 0;
        sockopt_getsockopt_read_ctx_optlen @ BPF_CGROUP_GETSOCKOPT: 32 == 64 => 36 = 0;
        sockopt_setsockopt_read_ctx_level @ BPF_CGROUP_SETSOCKOPT:
            24 == 123 => 32 = i64::from(-1_i32).cast_unsigned();
        sockopt_setsockopt_read_ctx_optname @ BPF_CGROUP_SETSOCKOPT:
            28 == 123 => 32 = i64::from(-1_i32).cast_unsigned();
        sockopt_setsockopt_read_ctx_optlen @ BPF_CGROUP_SETSOCKOPT:
            32 == 64 => 32 = i64::from(-1_i32).cast_unsigned();
    }

    #[inline(never)]
    fn sockopt_getsockopt_read_ctx_retval(
        context: &BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
    ) -> u64 {
        let _r6 = load32(ptr::from_ref(context).cast::<u8>(), 36);
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro stores($($name:ident @ $attach:ident: [$($off:literal = $value:expr),+];)+) {
        $(
            #[inline(never)]
            fn $name(context: &mut BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, $attach>) -> u64 {
                let context = ptr::from_mut(context).cast::<u8>();
                $(
                    let r0: u64 = $value;
                    store32(context, $off, r0);
                )+
                let r0: u64 = 1;
                bounded(r0, 0, 1)
            }
        )+
    }

    stores! {
        sockopt_getsockopt_deny_bigger_ctx_optlen @ BPF_CGROUP_GETSOCKOPT: [32 = 65, 36 = 0];
        sockopt_getsockopt_deny_negative_ctx_optlen_in_tcp_zerocopy_receive @ BPF_CGROUP_GETSOCKOPT:
            [32 = i64::from(-1_i32).cast_unsigned()];
        sockopt_getsockopt_support_smaller_ctx_optlen @ BPF_CGROUP_GETSOCKOPT: [32 = 32, 36 = 0];
        sockopt_setsockopt_allow_changing_ctx_level @ BPF_CGROUP_SETSOCKOPT: [24 = 0];
        sockopt_setsockopt_allow_changing_ctx_optname @ BPF_CGROUP_SETSOCKOPT: [28 = 1];
        sockopt_setsockopt_ctx_optlen_1_is_ok @ BPF_CGROUP_SETSOCKOPT:
            [32 = i64::from(-1_i32).cast_unsigned()];
        sockopt_setsockopt_deny_ctx_optlen_0_except_1 @ BPF_CGROUP_SETSOCKOPT:
            [32 = i64::from(-2_i32).cast_unsigned()];
        sockopt_setsockopt_deny_ctx_optlen_input_optlen @ BPF_CGROUP_SETSOCKOPT: [32 = 65];
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro checked_store($(
        $name:ident @ $attach:ident: $byte:expr => [$($off:literal = $value:expr),*];
    )+) {
        $(
            #[inline(never)]
            #[allow(unused_variables)]
            fn $name(context: &mut BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, $attach>, optval: &mut [u8]) -> u64 {
                let context = ptr::from_mut(context).cast::<u8>();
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
                    store32(context, $off, r0);
                )*
                let r0: u64 = 1;
                bounded(r0, 0, 1)
            }
        )+
    }

    checked_store! {
        sockopt_getsockopt_ignore_page_size_optlen @ BPF_CGROUP_GETSOCKOPT: 0xFF => [36 = 5];
        sockopt_getsockopt_rewrite_value @ BPF_CGROUP_GETSOCKOPT: 0xF0 => [36 = 0];
        sockopt_setsockopt_ignore_page_size_optlen @ BPF_CGROUP_SETSOCKOPT: 0xF0 => [];
        sockopt_setsockopt_allow_changing_ctx_optlen_within_bounds @ BPF_CGROUP_SETSOCKOPT:
            1 << 3 => [32 = 1];
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro ip_tos($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(
                _context: &BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>,
                optval: &[u8],
            ) -> u64 {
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
        _context: &BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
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
        _context: &BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_SETSOCKOPT,
        >,
        optval: &[u8],
    ) -> u64 {
        let r6 = optval.as_ptr();
        let _r0 = load32(r6, 0);
        let r0: u64 = 1;
        bounded(r0, 0, 1)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro attach_ended($($name:ident: $context:ty),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                ended()
            }
        )+
    }

    attach_ended!(
        sockopt_getsockopt_no_expected_attach_type: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT>,
        sockopt_setsockopt_no_expected_attach_type: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT>,
        sockopt_setsockopt_deny_read_ctx_retval: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>,
    );

    #[rustc_macro_transparency = "semiopaque"]
    macro store_ended($($name:ident: $context:ty => $r0:literal;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                let _r0: u64 = $r0;
                ended()
            }
        )+
    }

    store_ended! {
        sockopt_getsockopt_deny_writing_to_ctx_level: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT> => 1;
        sockopt_getsockopt_deny_writing_to_ctx_optname: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT> => 1;
        sockopt_getsockopt_deny_writing_to_ctx_optval: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT> => 1;
        sockopt_getsockopt_deny_writing_to_ctx_optval_end: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT> => 1;
        sockopt_setsockopt_deny_write_ctx_retval: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT> => 0;
        sockopt_setsockopt_deny_writing_to_ctx_optval: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT> => 1;
        sockopt_setsockopt_deny_writing_to_ctx_optval_end: BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT> => 1;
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
        sockopt_getsockopt_support_smaller_ctx_optlen,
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
        sockopt_can_attach_only_bpf_cgroup_setsockop,
        sockopt_can_attach_only_bpf_cgroup_getsockop,
        => [LinuxSafe, XDP]
    );
    pending!(
        sockopt_getsockopt_ignore_page_size_optlen,
        sockopt_getsockopt_rewrite_value,
        sockopt_setsockopt_ignore_page_size_optlen,
        sockopt_setsockopt_allow_changing_ctx_optlen_within_bounds,
        sockopt_setsockopt_allow_ip_tos_128,
        sockopt_setsockopt_deny_ip_tos_128,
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
            fn $name(_context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>) -> u64 {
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
            fn $name(context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>) -> u64 {
                let context = ptr::from_ref(context).cast::<u8>();
                let r1 = context;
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
    fn sysctl_ctx_write_sysctl_write_read_ok_narrow(
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let mut r7 = load16(r1, 0);
        r7 &= 1;
        let mut r0: u64 = 1;
        r0 = r0.wrapping_sub(r7);
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sysctl_ctx_write_sysctl_read_write_reject(
        _context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn sysctl_ctx_file_pos_sysctl_read_read_ok(
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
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
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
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
    fn sysctl_ctx_file_pos_sysctl_read_write_ok(
        context: &mut BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
        let r1 = ptr::from_mut(context).cast::<u8>();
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
            fn $name(context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>) -> u64 {
                let context = ptr::from_ref(context).cast::<u8>();
                let r1 = context;
                let mut frame = MaybeUninit::<[u8; 8]>::uninit();
                let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
                let r7 = r10.wrapping_offset(-8);
                let r0: u64 = 0;
                store64(r7, 0, r0);
                let r2 = r7;
                let r3: u64 = $len;
                let r4: u64 = $flags;
                let mut r0 =
                    bpf_sysctl_get_name(r1, r2, r3, r4);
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
    fn sysctl_sysctl_get_name_sysctl_full_ok(
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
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
        let mut r0 = bpf_sysctl_get_name(r1, r2, r3, r4);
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
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 16]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(16);
        let r7 = r10.wrapping_offset(-16);
        let r0: u64 = 0;
        store64(r7, 0, r0);
        store64(r7, 8, r0);
        let r2 = r7;
        let r3: u64 = 16;
        let r4: u64 = 0;
        let mut r0 = bpf_sysctl_get_name(r1, r2, r3, r4);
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
            fn $name(context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>) -> u64 {
                let context = ptr::from_ref(context).cast::<u8>();
                let r1 = context;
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
                    bpf_sysctl_get_current_value(r1, r2, r3);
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
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r2 = r7;
        let r3: u64 = 8;
        let mut r0 = bpf_sysctl_get_current_value(r1, r2, r3);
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
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
        fixup_value: u64,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r2 = r7;
        let r3: u64 = 8;
        let mut r0 = bpf_sysctl_get_current_value(r1, r2, r3);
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
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r0: u64 = 0;
        store64(r7, 0, r0);
        let r2 = r7;
        let r3: u64 = 8;
        let mut r0 = bpf_sysctl_get_new_value(r1, r2, r3);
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
    fn sysctl_sysctl_get_new_value_sysctl_write_ok(
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r2 = r7;
        let r3: u64 = 4;
        let mut r0 = bpf_sysctl_get_new_value(r1, r2, r3);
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
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 24]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(24);
        let r7 = r10.wrapping_offset(-24);
        let r2 = r7;
        let r3: u64 = 24;
        let mut r0 = bpf_sysctl_get_new_value(r1, r2, r3);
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
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r0: u64 = 0;
        store8(r7, 3, r0);
        let r2 = r7;
        let r3: u64 = 3;
        let mut r0 = bpf_sysctl_get_new_value(r1, r2, r3);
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
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r0 =
            i64::from(u32::from_be(0x36303000).cast_signed()).cast_unsigned();
        store64(r7, 0, r0);
        let r2 = r7;
        let r3: u64 = 3;
        let mut r0 = bpf_sysctl_set_new_value(r1, r2, r3);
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
        context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
        fixup_value: u64,
    ) -> u64 {
        let r1 = ptr::from_ref(context).cast::<u8>();
        let mut frame = MaybeUninit::<[u8; 8]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(8);
        let r7 = r10.wrapping_offset(-8);
        let r0 = fixup_value;
        store64(r7, 0, r0);
        let r2 = r7;
        let r3: u64 = 3;
        let mut r0 = bpf_sysctl_set_new_value(r1, r2, r3);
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
            fn $name(_context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>) -> u64 {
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
                let mut r0 = $helper(r1, r2, r3, r4.cast());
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
            fn $name(_context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>) -> u64 {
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
                let mut r0 = bpf_strtoul(r1, r2, r3, r4.cast());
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
    fn sysctl_bpf_strtoul_multi_number_string(
        _context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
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
        let mut r0 = bpf_strtoul(r1, r2, r3, r4.cast());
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
                r0 = bpf_strtoul(r1, r2, r3, r4.cast());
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
    fn sysctl_bpf_strtoul_buf_len_0_reject(
        _context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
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
    fn sysctl_bpf_strtol_max_long(
        _context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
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
        let mut r0 = bpf_strtol(r1, r2, r3, r4.cast());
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
    fn sysctl_bpf_strtol_overflow_erange(
        _context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL>,
    ) -> u64 {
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
        let mut r0 = bpf_strtol(r1, r2, r3, r4.cast());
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
    fn is_tcp_mem(
        ctx: *const BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL, BPF_CGROUP_SYSCTL>,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let mut name = [0_u8; 17];
        let ret = low32(bpf_sysctl_get_name(ctx, name.as_mut_ptr(), 17, 0))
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
            fn $name(context: &BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL, BPF_CGROUP_SYSCTL>) -> u64 {
                let sysctl = ptr::from_ref(context);
                let ctx = sysctl.cast::<u8>();
                let mut tcp_mem: [u64; 3] = [0, 0, 0];
                let mut value = MaybeUninit::<[u8; 0x40]>::uninit();
                let mut off: u8 = 0;
                if load32(ctx, 0) != 0 {
                    return bounded(0, 0, 1);
                }
                if is_tcp_mem(sysctl) == 0 {
                    return bounded(0, 0, 1);
                }
                let mut ret = low32(
                    bpf_sysctl_get_current_value(
                        ctx,
                        value.as_mut_ptr().cast(),
                        u64::from(MAX_VALUE_STR_LEN.cast_unsigned()),
                    ).cast_signed()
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
                        ).cast_signed()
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

        pending!($($name,)+ => [LinuxSafe, XDP]);
    }

    sysctl_tcp_mem!(
        sysctl_c_prog_deny_all_writes,
        sysctl_c_prog_deny_access_by_name,
        sysctl_c_prog_read_tcp_mem,
    );
};

/// `progs/test_xdp_devmap_helpers.c`, `xdpdm_devlog`: an `xdp` program,
/// loaded without the `BPF_XDP_DEVMAP` attach type, prints the 42 bytes of
/// `"devmap redirect: dev %u -> dev %u len %u\n"` with `ingress_ifindex`
/// (12 of `struct xdp_md`), `egress_ifindex` (24) and `data_end - data`,
/// returning `XDP_PASS` (2). "neg_xdp_devmap_helpers" of
/// `prog_tests/xdp_devmap_attach.c` states `ASSERT_EQ(skel, NULL, "Load of
/// XDP program accessing egress ifindex without attach type")`: the kernel
/// ends the load, the field `egress_ifindex` standing outside the accesses
/// of the attach type (`invalid bpf_context access`).
const _: () = {
    #[inline(never)]
    fn xdpdm_devlog(
        context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &[u8],
    ) -> u64 {
        let fmt = *b"devmap redirect: dev %u -> dev %u len %u\n\0";
        let _len = packet.len();
        let _ingress_ifindex = load32(ptr::from_ref(context).cast::<u8>(), 12);
        ended();
        bpf_trace_printk(fmt.as_ptr(), 42);
        2
    }

    breaks!(xdpdm_devlog => [LinuxSafe, XDP]);
};

/// `progs/test_pkt_md_access.c:19`, `test_pkt_md_access`: the `tc` program
/// reads `len` (0) of `struct __sk_buff` through a 1-, 2- and 4-byte load,
/// `protocol` (16) through a 2- and 4-byte load and `hash` (68) through a
/// 1-, 2- and 4-byte load (`TEST_FIELD`, the narrow loads at the start of
/// each field on the little-endian kernel), returning `TC_ACT_SHOT` (2)
/// where a narrow load differs from the 4-byte load masked with `0xFF`,
/// `0xFFFF` or `0xFFFFFFFF`, and `TC_ACT_OK` (0) after the eight checks.
/// `prog_tests/pkt_md_access.c` states `CHECK_FAIL(err)` on
/// `bpf_prog_test_load` of `test_pkt_md_access.bpf.o`: the kernel loads the
/// program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro test_field($skb:ident, $load:ident, $field:expr, $mask:expr) {
        if $load($skb, $field) != load32($skb, $field) & $mask {
            return 2;
        }
    }

    #[inline(never)]
    fn test_pkt_md_access(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_ref(context).cast::<u8>();
        test_field!(skb, load8, 0, 0xFF);
        test_field!(skb, load16, 0, 0xFFFF);
        test_field!(skb, load32, 0, 0xFFFFFFFF);
        test_field!(skb, load16, 16, 0xFFFF);
        test_field!(skb, load32, 16, 0xFFFFFFFF);
        test_field!(skb, load8, 68, 0xFF);
        test_field!(skb, load16, 68, 0xFFFF);
        test_field!(skb, load32, 68, 0xFFFFFFFF);
        0
    }

    holds!(test_pkt_md_access => [LinuxSafe, XDP]);
};

/// `progs/test_skb_ctx.c:10`, `process`: the `tc` program returns 1 where
/// `cb[i]` (48 + 4 * `i`) differs from `i + 1` for `i` from 0 to 4,
/// adding 1 to each `cb[i]` it passes, then adds 1 to `priority` (32),
/// `tstamp` (152, 8 bytes) and `mark` (8), and returns 1 where `wire_len`
/// (160) differs from 100, `gso_segs` (164) from 8, `gso_size` (176) from
/// 10, `ingress_ifindex` (36) from 11, `ifindex` (40) from 1 or `hwtstamp`
/// (184, 8 bytes) from 11, returning 0 otherwise. `prog_tests/skb_ctx.c`
/// states `ASSERT_OK(err, "load")` on `bpf_prog_test_load` of
/// `test_skb_ctx.bpf.o`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn process(context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_mut(context).cast::<u8>();
        for i in 0..5_u8 {
            let off = 48 + 4 * isize::from(i);
            if load32(skb, off) != u64::from(i) + 1 {
                return 1;
            }
            store32(skb, off, load32(skb, off).wrapping_add(1));
        }
        store32(skb, 32, load32(skb, 32).wrapping_add(1));
        store64(skb, 152, load64(skb, 152).wrapping_add(1));
        store32(skb, 8, load32(skb, 8).wrapping_add(1));
        if load32(skb, 160) != 100 {
            return 1;
        }
        if load32(skb, 164) != 8 {
            return 1;
        }
        if load32(skb, 176) != 10 {
            return 1;
        }
        if load32(skb, 36) != 11 {
            return 1;
        }
        if load32(skb, 40) != 1 {
            return 1;
        }
        if load64(skb, 184) != 11 {
            return 1;
        }
        0
    }

    pending!(process => [LinuxSafe, XDP]);
};

/// `progs/cgroup_skb_direct_packet_access.c:9`, `direct_packet_access`:
/// the `cgroup_skb/ingress` program stores `data_end` (80) of `struct
/// __sk_buff`, a field the kernel admits to the privileged loader of a
/// `cgroup_skb` program, into the global `data_end` and returns 1.
/// `prog_tests/cgroup_skb_direct_packet_access.c` states
/// `ASSERT_OK_PTR(skel, "cgroup_skb_direct_packet_access__open_and_load")`:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn direct_packet_access(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
        packet: &[u8],
        data_end: &mut u32,
    ) -> u64 {
        *data_end = low32(address(packet.as_ptr_range().end));
        bounded(1, 0, 1)
    }

    pending!(direct_packet_access => [LinuxSafe, XDP]);
};

/// `progs/fentry_test.c:8` to `:69`, `test1` to `test8`: the `fentry`
/// programs of `bpf_fentry_test1` to `bpf_fentry_test8` read their
/// arguments from the 8-byte slots of the argument array (`BPF_PROG`, each
/// slot narrowed to the type of its argument: `int` to its low 32 bits,
/// `char` and `short` to their low 8 and 16 bits, signed) and store 1 into
/// the global `testN_result` where every argument equals the value the test
/// function passes (1; 2, 3; 4, 5, 6; 7, 8, 9, 10; 11 to 15; 16 to 21),
/// 0 otherwise; `test7` stores 1 where its pointer argument stands null and
/// `test8` where the field `a` (0) of the `struct bpf_fentry_test_t` its
/// argument points to holds null, a probe load of a BTF pointer; each
/// returns 0. `prog_tests/fentry_test.c` states `ASSERT_OK(err,
/// "fentry_skel_load")` on `fentry_test_lskel__load`: the kernel loads the
/// eight programs.
const _: () = {
    #[inline(always)]
    fn arg<
        const N: usize,
        const PROG_TYPE: u32,
        const EXPECTED_ATTACH_TYPE: u32,
    >(
        context: &BpfRawTracepointArgs<N, PROG_TYPE, EXPECTED_ATTACH_TYPE>,
        i: isize,
    ) -> u64 {
        load64(ptr::from_ref(context).cast::<u8>(), 8 * i)
    }

    #[inline(never)]
    fn test1(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test1_result: &mut u64,
    ) -> u64 {
        *test1_result = u64::from(low32(arg(context, 0)).cast_signed() == 1);
        0
    }

    #[inline(never)]
    fn test2(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test2_result: &mut u64,
    ) -> u64 {
        *test2_result = u64::from(
            low32(arg(context, 0)).cast_signed() == 2 && arg(context, 1) == 3,
        );
        0
    }

    #[inline(never)]
    fn test3(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test3_result: &mut u64,
    ) -> u64 {
        *test3_result = u64::from(
            low8(arg(context, 0)).cast_signed() == 4
                && low32(arg(context, 1)).cast_signed() == 5
                && arg(context, 2) == 6,
        );
        0
    }

    #[inline(never)]
    fn test4(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test4_result: &mut u64,
    ) -> u64 {
        *test4_result = u64::from(
            arg(context, 0) == 7
                && low8(arg(context, 1)).cast_signed() == 8
                && low32(arg(context, 2)).cast_signed() == 9
                && arg(context, 3) == 10,
        );
        0
    }

    #[inline(never)]
    fn test5(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test5_result: &mut u64,
    ) -> u64 {
        *test5_result = u64::from(
            arg(context, 0) == 11
                && arg(context, 1) == 12
                && low16(arg(context, 2)).cast_signed() == 13
                && low32(arg(context, 3)).cast_signed() == 14
                && arg(context, 4) == 15,
        );
        0
    }

    #[inline(never)]
    fn test6(
        context: &BpfRawTracepointArgs<
            6,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test6_result: &mut u64,
    ) -> u64 {
        *test6_result = u64::from(
            arg(context, 0) == 16
                && arg(context, 1) == 17
                && low16(arg(context, 2)).cast_signed() == 18
                && low32(arg(context, 3)).cast_signed() == 19
                && arg(context, 4) == 20
                && arg(context, 5) == 21,
        );
        0
    }

    #[inline(never)]
    fn test7(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test7_result: &mut u64,
    ) -> u64 {
        if arg(context, 0) == 0 {
            *test7_result = 1;
        }
        0
    }

    #[inline(never)]
    fn test8(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test8_result: &mut u64,
    ) -> u64 {
        let arg: *const u8 =
            ptr::with_exposed_provenance(offset(arg(context, 0)));
        let mut a = 0_u64;
        bpf_probe_read_kernel((&raw mut a).cast(), 8, arg);
        if a == 0 {
            *test8_result = 1;
        }
        0
    }

    holds!(test1, test2, test3, test4, test5, test6, test7, test8 => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/fexit_test.c:8` to `:70`, `test1` to `test8`: the `fexit`
/// programs of `bpf_fentry_test1` to `bpf_fentry_test8` read the arguments
/// the way the `fentry` programs above read them, and the `int` return value
/// from the slot past them, and store 1 into `testN_result` where the
/// arguments and the return value (2, 5, 15, 34, 65, 111) match, 0
/// otherwise; `test7` stores 1 where its pointer argument stands null and
/// `test8` where the field `a` of its argument holds null; each returns 0.
/// `prog_tests/fexit_test.c` states `ASSERT_OK(err, "fexit_skel_load")` on
/// `fexit_test_lskel__load`: the kernel loads the eight programs.
const _: () = {
    #[inline(always)]
    fn arg<
        const N: usize,
        const PROG_TYPE: u32,
        const EXPECTED_ATTACH_TYPE: u32,
    >(
        context: &BpfRawTracepointArgs<N, PROG_TYPE, EXPECTED_ATTACH_TYPE>,
        i: isize,
    ) -> u64 {
        load64(ptr::from_ref(context).cast::<u8>(), 8 * i)
    }

    #[inline(never)]
    fn test1(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test1_result: &mut u64,
    ) -> u64 {
        *test1_result = u64::from(
            low32(arg(context, 0)).cast_signed() == 1
                && low32(arg(context, 1)).cast_signed() == 2,
        );
        0
    }

    #[inline(never)]
    fn test2(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test2_result: &mut u64,
    ) -> u64 {
        *test2_result = u64::from(
            low32(arg(context, 0)).cast_signed() == 2
                && arg(context, 1) == 3
                && low32(arg(context, 2)).cast_signed() == 5,
        );
        0
    }

    #[inline(never)]
    fn test3(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test3_result: &mut u64,
    ) -> u64 {
        *test3_result = u64::from(
            low8(arg(context, 0)).cast_signed() == 4
                && low32(arg(context, 1)).cast_signed() == 5
                && arg(context, 2) == 6
                && low32(arg(context, 3)).cast_signed() == 15,
        );
        0
    }

    #[inline(never)]
    fn test4(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test4_result: &mut u64,
    ) -> u64 {
        *test4_result = u64::from(
            arg(context, 0) == 7
                && low8(arg(context, 1)).cast_signed() == 8
                && low32(arg(context, 2)).cast_signed() == 9
                && arg(context, 3) == 10
                && low32(arg(context, 4)).cast_signed() == 34,
        );
        0
    }

    #[inline(never)]
    fn test5(
        context: &BpfRawTracepointArgs<
            6,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test5_result: &mut u64,
    ) -> u64 {
        *test5_result = u64::from(
            arg(context, 0) == 11
                && arg(context, 1) == 12
                && low16(arg(context, 2)).cast_signed() == 13
                && low32(arg(context, 3)).cast_signed() == 14
                && arg(context, 4) == 15
                && low32(arg(context, 5)).cast_signed() == 65,
        );
        0
    }

    #[inline(never)]
    fn test6(
        context: &BpfRawTracepointArgs<
            7,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test6_result: &mut u64,
    ) -> u64 {
        *test6_result = u64::from(
            arg(context, 0) == 16
                && arg(context, 1) == 17
                && low16(arg(context, 2)).cast_signed() == 18
                && low32(arg(context, 3)).cast_signed() == 19
                && arg(context, 4) == 20
                && arg(context, 5) == 21
                && low32(arg(context, 6)).cast_signed() == 111,
        );
        0
    }

    #[inline(never)]
    fn test7(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test7_result: &mut u64,
    ) -> u64 {
        if arg(context, 0) == 0 {
            *test7_result = 1;
        }
        0
    }

    #[inline(never)]
    fn test8(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test8_result: &mut u64,
    ) -> u64 {
        let arg: *const u8 =
            ptr::with_exposed_provenance(offset(arg(context, 0)));
        let mut a = 0_u64;
        bpf_probe_read_kernel((&raw mut a).cast(), 8, arg);
        if a == 0 {
            *test8_result = 1;
        }
        0
    }

    holds!(test1, test2, test3, test4, test5, test6, test7, test8 => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/fentry_many_args.c:8` to `:36` and `progs/fexit_many_args.c:8` to
/// `:38`, `test1` to `test3` of each: the `fentry` and `fexit` programs of
/// `bpf_testmod_fentry_test7` (7 arguments) and `bpf_testmod_fentry_test11`
/// (11 arguments, read as their declared types by `test2` and as `__u64`
/// by `test3`) store 1 into `testN_result` where the arguments equal 16 to
/// 26 in order and, for `fexit`, the return value equals 133 or 231, 0
/// otherwise, each returning 0. `prog_tests/fentry_test.c` and
/// `prog_tests/fexit_test.c` state `ASSERT_OK_PTR(fentry_skel,
/// "fentry_many_args_skel_load")` and `ASSERT_OK_PTR(fexit_skel,
/// "fexit_many_args_skel_load")` on their `__open_and_load`: the kernel loads
/// the six programs.
const _: () = {
    #[inline(always)]
    fn arg<
        const N: usize,
        const PROG_TYPE: u32,
        const EXPECTED_ATTACH_TYPE: u32,
    >(
        context: &BpfRawTracepointArgs<N, PROG_TYPE, EXPECTED_ATTACH_TYPE>,
        i: isize,
    ) -> u64 {
        load64(ptr::from_ref(context).cast::<u8>(), 8 * i)
    }

    #[inline(always)]
    fn seven<
        const N: usize,
        const PROG_TYPE: u32,
        const EXPECTED_ATTACH_TYPE: u32,
    >(
        context: &BpfRawTracepointArgs<N, PROG_TYPE, EXPECTED_ATTACH_TYPE>,
    ) -> bool {
        arg(context, 0) == 16
            && arg(context, 1) == 17
            && low16(arg(context, 2)).cast_signed() == 18
            && low32(arg(context, 3)).cast_signed() == 19
            && arg(context, 4) == 20
            && low8(arg(context, 5)).cast_signed() == 21
            && low32(arg(context, 6)).cast_signed() == 22
    }

    #[inline(always)]
    fn eleven<
        const N: usize,
        const PROG_TYPE: u32,
        const EXPECTED_ATTACH_TYPE: u32,
    >(
        context: &BpfRawTracepointArgs<N, PROG_TYPE, EXPECTED_ATTACH_TYPE>,
    ) -> bool {
        seven(context)
            && low32(arg(context, 7)) == 23
            && arg(context, 8).cast_signed() == 24
            && arg(context, 9) == 25
            && arg(context, 10) == 26
    }

    #[inline(always)]
    fn eleven_u64<
        const N: usize,
        const PROG_TYPE: u32,
        const EXPECTED_ATTACH_TYPE: u32,
    >(
        context: &BpfRawTracepointArgs<N, PROG_TYPE, EXPECTED_ATTACH_TYPE>,
    ) -> bool {
        arg(context, 0) == 16
            && arg(context, 1) == 17
            && arg(context, 2) == 18
            && arg(context, 3) == 19
            && arg(context, 4) == 20
            && arg(context, 5) == 21
            && arg(context, 6) == 22
            && arg(context, 7) == 23
            && arg(context, 8) == 24
            && arg(context, 9) == 25
            && arg(context, 10) == 26
    }

    #[inline(never)]
    fn test1(
        context: &BpfRawTracepointArgs<
            7,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test1_result: &mut u64,
    ) -> u64 {
        *test1_result = u64::from(seven(context));
        0
    }

    #[inline(never)]
    fn test2(
        context: &BpfRawTracepointArgs<
            11,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test2_result: &mut u64,
    ) -> u64 {
        *test2_result = u64::from(eleven(context));
        0
    }

    #[inline(never)]
    fn test3(
        context: &BpfRawTracepointArgs<
            11,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test3_result: &mut u64,
    ) -> u64 {
        *test3_result = u64::from(eleven_u64(context));
        0
    }

    holds!(test1, test2, test3 => [LinuxSafe, XDP]);
};

const _: () = {
    #[inline(always)]
    fn arg<
        const N: usize,
        const PROG_TYPE: u32,
        const EXPECTED_ATTACH_TYPE: u32,
    >(
        context: &BpfRawTracepointArgs<N, PROG_TYPE, EXPECTED_ATTACH_TYPE>,
        i: isize,
    ) -> u64 {
        load64(ptr::from_ref(context).cast::<u8>(), 8 * i)
    }

    #[inline(always)]
    fn seven<
        const N: usize,
        const PROG_TYPE: u32,
        const EXPECTED_ATTACH_TYPE: u32,
    >(
        context: &BpfRawTracepointArgs<N, PROG_TYPE, EXPECTED_ATTACH_TYPE>,
    ) -> bool {
        arg(context, 0) == 16
            && arg(context, 1) == 17
            && low16(arg(context, 2)).cast_signed() == 18
            && low32(arg(context, 3)).cast_signed() == 19
            && arg(context, 4) == 20
            && low8(arg(context, 5)).cast_signed() == 21
            && low32(arg(context, 6)).cast_signed() == 22
    }

    #[inline(always)]
    fn eleven<
        const N: usize,
        const PROG_TYPE: u32,
        const EXPECTED_ATTACH_TYPE: u32,
    >(
        context: &BpfRawTracepointArgs<N, PROG_TYPE, EXPECTED_ATTACH_TYPE>,
    ) -> bool {
        seven(context)
            && low32(arg(context, 7)) == 23
            && arg(context, 8).cast_signed() == 24
            && arg(context, 9) == 25
            && arg(context, 10) == 26
    }

    #[inline(never)]
    fn test1(
        context: &BpfRawTracepointArgs<
            8,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test1_result: &mut u64,
    ) -> u64 {
        *test1_result = u64::from(
            seven(context) && low32(arg(context, 7)).cast_signed() == 133,
        );
        0
    }

    #[inline(never)]
    fn test2(
        context: &BpfRawTracepointArgs<
            12,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test2_result: &mut u64,
    ) -> u64 {
        *test2_result = u64::from(
            eleven(context) && low32(arg(context, 11)).cast_signed() == 231,
        );
        0
    }

    #[inline(never)]
    fn test3(
        context: &BpfRawTracepointArgs<
            12,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test3_result: &mut u64,
    ) -> u64 {
        *test3_result = u64::from(
            arg(context, 0) == 16
                && arg(context, 1) == 17
                && arg(context, 2) == 18
                && arg(context, 3) == 19
                && arg(context, 4) == 20
                && arg(context, 5) == 21
                && arg(context, 6) == 22
                && arg(context, 7) == 23
                && arg(context, 8) == 24
                && arg(context, 9) == 25
                && arg(context, 10) == 26
                && arg(context, 11) == 231,
        );
        0
    }

    holds!(test1, test2, test3 => [LinuxSafe, XDP]);
};

/// `progs/get_func_args_test.c:8` to `:131`, `test1`, `test2`,
/// `fmod_ret_test`, `fexit_test`, `tp_test1` and `tp_test2`, and
/// `progs/get_func_args_fsession_test.c:8`, `test1`: each program stores
/// into its global `testN_result` whether `bpf_get_func_arg_cnt(ctx)`
/// answers the count of arguments of the traced function (1, 2, 2, 2, 1,
/// 2), `bpf_get_func_arg(ctx, i, &v)` answers 0 with the argument value for
/// each argument (the `int` 1 or 2 through its low 32 bits, the `__u64` 3,
/// the pointer `_b` of `bpf_modify_return_test`) and `-EINVAL` (-22) for the
/// index past them, and `bpf_get_func_ret(ctx, &ret)` answers
/// `-EOPNOTSUPP` (-95) in `fentry`, 0 with 5 in `fexit` of
/// `bpf_fentry_test2`, 0 with 0 in `fmod_ret`, 0 with 1234 in `fexit` of
/// `bpf_modify_return_test` and 0 with 2 or 0 at the return or the entry of
/// the `fsession` program, each `&=` onto the result; `fmod_ret_test`
/// returns 1234 and the others 0. `prog_tests/get_func_args_test.c` states
/// `ASSERT_OK_PTR(skel, "get_func_args_test__open_and_load")` and
/// `ASSERT_OK_PTR(skel, "get_func_args_fsession_test__open_and_load")`: the
/// kernel loads the seven programs.
const _: () = {
    #[inline(always)]
    fn get<const N: usize, const EXPECTED_ATTACH_TYPE: u32>(
        ctx: *const BpfRawTracepointArgs<
            N,
            BPF_PROG_TYPE_TRACING,
            EXPECTED_ATTACH_TYPE,
        >,
        n: u32,
    ) -> (i64, u64) {
        let mut value: u64 = 0;
        let err = bpf_get_func_arg(ctx.cast(), u64::from(n), &raw mut value)
            .cast_signed();
        (err, value)
    }

    #[inline(always)]
    fn ret<const N: usize, const EXPECTED_ATTACH_TYPE: u32>(
        ctx: *const BpfRawTracepointArgs<
            N,
            BPF_PROG_TYPE_TRACING,
            EXPECTED_ATTACH_TYPE,
        >,
    ) -> (i64, u64) {
        let mut value: u64 = 0;
        let err = bpf_get_func_ret(ctx.cast(), &raw mut value).cast_signed();
        (err, value)
    }

    #[inline(never)]
    fn test1(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test1_result: &mut u64,
    ) -> u64 {
        let typed = ptr::from_ref(context);
        let ctx = typed.cast::<u8>();
        let cnt = bpf_get_func_arg_cnt(ctx);
        *test1_result = u64::from(cnt == 1);
        let (err, a) = get(typed, 0);
        *test1_result &= u64::from(err == 0 && low32(a).cast_signed() == 1);
        let (err, _z) = get(typed, 1);
        *test1_result &= u64::from(err == -22);
        let (err, _ret) = ret(typed);
        *test1_result &= u64::from(err == -95);
        0
    }

    #[inline(never)]
    fn test2(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test2_result: &mut u64,
    ) -> u64 {
        let typed = ptr::from_ref(context);
        let ctx = typed.cast::<u8>();
        let cnt = bpf_get_func_arg_cnt(ctx);
        *test2_result = u64::from(cnt == 2);
        let (err, a) = get(typed, 0);
        *test2_result &= u64::from(err == 0 && low32(a).cast_signed() == 2);
        let (err, b) = get(typed, 1);
        *test2_result &= u64::from(err == 0 && b == 3);
        let (err, _z) = get(typed, 2);
        *test2_result &= u64::from(err == -22);
        let (err, ret) = ret(typed);
        *test2_result &= u64::from(err == 0 && ret == 5);
        0
    }

    #[inline(never)]
    fn fmod_ret_test(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_MODIFY_RETURN,
        >,
        test3_result: &mut u64,
    ) -> u64 {
        let typed = ptr::from_ref(context);
        let ctx = typed.cast::<u8>();
        let b_arg = load64(ctx, 8);
        let cnt = bpf_get_func_arg_cnt(ctx);
        *test3_result = u64::from(cnt == 2);
        let (err, a) = get(typed, 0);
        *test3_result &= u64::from(err == 0 && low32(a).cast_signed() == 1);
        let (err, b) = get(typed, 1);
        *test3_result &= u64::from(err == 0 && b == b_arg);
        let (err, _z) = get(typed, 2);
        *test3_result &= u64::from(err == -22);
        let (err, ret) = ret(typed);
        *test3_result &= u64::from(err == 0 && ret == 0);
        1234
    }

    #[inline(never)]
    fn fexit_test(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test4_result: &mut u64,
    ) -> u64 {
        let typed = ptr::from_ref(context);
        let ctx = typed.cast::<u8>();
        let b_arg = load64(ctx, 8);
        let cnt = bpf_get_func_arg_cnt(ctx);
        *test4_result = u64::from(cnt == 2);
        let (err, a) = get(typed, 0);
        *test4_result &= u64::from(err == 0 && low32(a).cast_signed() == 1);
        let (err, b) = get(typed, 1);
        *test4_result &= u64::from(err == 0 && b == b_arg);
        let (err, _z) = get(typed, 2);
        *test4_result &= u64::from(err == -22);
        let (err, ret) = ret(typed);
        *test4_result &= u64::from(err == 0 && ret == 1234);
        0
    }

    #[inline(never)]
    fn tp_test1(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        test5_result: &mut u64,
    ) -> u64 {
        let typed = ptr::from_ref(context);
        let ctx = typed.cast::<u8>();
        let cnt = bpf_get_func_arg_cnt(ctx);
        *test5_result = u64::from(cnt == 1);
        let (err, a) = get(typed, 0);
        *test5_result &= u64::from(err == 0 && low32(a).cast_signed() == 1);
        let (err, _z) = get(typed, 1);
        *test5_result &= u64::from(err == -22);
        0
    }

    #[inline(never)]
    fn tp_test2(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        test6_result: &mut u64,
    ) -> u64 {
        let typed = ptr::from_ref(context);
        let ctx = typed.cast::<u8>();
        let cnt = bpf_get_func_arg_cnt(ctx);
        *test6_result = u64::from(cnt == 2);
        let (err, a) = get(typed, 0);
        *test6_result &= u64::from(err == 0 && low32(a).cast_signed() == 2);
        let (err, b) = get(typed, 1);
        *test6_result &= u64::from(err == 0 && b == 3);
        let (err, _z) = get(typed, 2);
        *test6_result &= u64::from(err == -22);
        0
    }

    holds!(test1, test2, fmod_ret_test, fexit_test, tp_test1, tp_test2 => [
        LinuxSafe, XDP,
    ]);
};

const _: () = {
    #[inline(never)]
    fn test1(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FSESSION,
        >,
        test1_result: &mut u64,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let mut a: u64 = 0;
        let mut z: u64 = 0;
        let mut ret: u64 = 0;
        let cnt = bpf_get_func_arg_cnt(ctx);
        *test1_result = u64::from(cnt == 1);
        let err = bpf_get_func_arg(ctx, 0, &raw mut a).cast_signed();
        *test1_result &= u64::from(err == 0 && low32(a).cast_signed() == 1);
        let err = bpf_get_func_arg(ctx, 1, &raw mut z).cast_signed();
        *test1_result &= u64::from(err == -22);
        if bpf_session_is_return(ctx) != 0 {
            let err = bpf_get_func_ret(ctx, &raw mut ret).cast_signed();
            *test1_result &= u64::from(err == 0 && ret == 2);
        } else {
            let err = bpf_get_func_ret(ctx, &raw mut ret).cast_signed();
            *test1_result &= u64::from(err == 0 && ret == 0);
        }
        0
    }

    holds!(test1 => [LinuxSafe, XDP]);
};

/// `progs/get_func_ip_test.c:15` to `:78`, `test1` to `test8`,
/// `progs/get_func_ip_uprobe_test.c:4`, `test1`, and
/// `progs/get_func_ip_fsession_test.c:4`, `test1`: each program stores into
/// its global `testN_result` whether `bpf_get_func_ip(ctx)` answers the
/// address of the traced function, the `__ksym` address of
/// `bpf_fentry_test1` to `bpf_fentry_test4` and `bpf_modify_return_test`
/// for the `fentry`, `fexit`, `kprobe`, `kretprobe` and `fmod_ret`
/// programs, 0 for the `kprobe` at an offset (`test6`), the global
/// `uprobe_trigger` for the `uprobe` and `uretprobe` programs and
/// `uprobe_trigger_body + 1` for the `uprobe` at that offset; the
/// `fsession` program stores it into `test1_exit_result` or
/// `test1_entry_result` as `bpf_session_is_return(ctx)` answers. `test5`
/// returns its `int` argument `ret`, the others 0. The global function
/// `unused` stays outside every program. `prog_tests/get_func_ip_test.c`
/// states `ASSERT_OK(err, "get_func_ip_test__load")` (with `test6` switched
/// on in its second load), `ASSERT_OK_PTR(skel,
/// "get_func_ip_uprobe_test__open_and_load")` and `ASSERT_OK_PTR(skel,
/// "get_func_ip_fsession_test__open_and_load")`: the kernel loads the ten
/// programs.
const _: () = {
    #[inline(never)]
    fn test1(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        bpf_fentry_test1: *const u8,
        test1_result: &mut u64,
    ) -> u64 {
        let addr = bpf_get_func_ip(ptr::from_ref(context).cast::<u8>());
        *test1_result = u64::from(addr == address(bpf_fentry_test1));
        0
    }

    #[inline(never)]
    fn test2(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        bpf_fentry_test2: *const u8,
        test2_result: &mut u64,
    ) -> u64 {
        let addr = bpf_get_func_ip(ptr::from_ref(context).cast::<u8>());
        *test2_result = u64::from(addr == address(bpf_fentry_test2));
        0
    }

    #[inline(never)]
    fn test3(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bpf_fentry_test3: *const u8,
        test3_result: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let addr = bpf_get_func_ip(context);
        *test3_result = u64::from(addr == address(bpf_fentry_test3));
        0
    }

    #[inline(never)]
    fn test4(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        bpf_fentry_test4: *const u8,
        test4_result: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let addr = bpf_get_func_ip(context);
        *test4_result = u64::from(addr == address(bpf_fentry_test4));
        0
    }

    #[inline(never)]
    fn test5(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_MODIFY_RETURN,
        >,
        bpf_modify_return_test: *const u8,
        test5_result: &mut u64,
    ) -> u64 {
        let ret = low32(load64(ptr::from_ref(context).cast::<u8>(), 16))
            .cast_signed();
        let addr = bpf_get_func_ip(ptr::from_ref(context).cast::<u8>());
        *test5_result = u64::from(addr == address(bpf_modify_return_test));
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn test6(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        test6_result: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let addr = bpf_get_func_ip(context);
        *test6_result = u64::from(addr == 0);
        0
    }

    #[inline(never)]
    fn test7(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        uprobe_trigger: &u64,
        test7_result: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let addr = bpf_get_func_ip(context);
        *test7_result = u64::from(addr == *uprobe_trigger);
        0
    }

    #[inline(never)]
    fn test8(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        uprobe_trigger: &u64,
        test8_result: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let addr = bpf_get_func_ip(context);
        *test8_result = u64::from(addr == *uprobe_trigger);
        0
    }

    holds!(test6, test7, test8 => [LinuxSafe, XDP]);
    pending!(test1, test2, test3, test4, test5 => [LinuxSafe, XDP]);
};

const _: () = {
    #[inline(never)]
    fn test1(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        uprobe_trigger_body: &u64,
        test1_result: &mut u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let addr = bpf_get_func_ip(context);
        *test1_result = u64::from(addr == uprobe_trigger_body.wrapping_add(1));
        0
    }

    holds!(test1 => [LinuxSafe, XDP]);
};

const _: () = {
    #[inline(never)]
    fn test1(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FSESSION,
        >,
        bpf_fentry_test1: *const u8,
        test1_entry_result: &mut u64,
        test1_exit_result: &mut u64,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let addr = bpf_get_func_ip(ctx);
        if bpf_session_is_return(ctx) != 0 {
            *test1_exit_result = u64::from(addr == address(bpf_fentry_test1));
        } else {
            *test1_entry_result = u64::from(addr == address(bpf_fentry_test1));
        }
        0
    }

    pending!(test1 => [LinuxSafe, XDP]);
};

/// `progs/tracing_struct.c:31` to `:138`, `test_struct_arg_1` to
/// `test_struct_arg_11`, `test_union_arg_1` and `test_union_arg_2`: the
/// `fentry` and `fexit` programs of the `bpf_testmod_test_struct_arg_*` and
/// `bpf_testmod_test_union_arg_*` functions read struct and union arguments
/// passed by value from the slots of the argument array (`BPF_PROG2`: the
/// 16-byte `struct bpf_testmod_struct_arg_2` and `union
/// bpf_testmod_union_arg_2` take two slots, the 4-byte `struct
/// bpf_testmod_struct_arg_1` and `union bpf_testmod_union_arg_1` one, an
/// `fexit` return value the slot past the arguments) and store each field,
/// argument and return value, sign-extended, into its `long` global;
/// `test_struct_arg_2` stores the count of `bpf_get_func_arg_cnt` into
/// `t1_nregs` and the four slots of `bpf_get_func_arg` into `t1_reg0` to
/// `t1_reg3`, the last two narrowed to `int`; `test_struct_arg_11` stores
/// `a->b[0]`, the first `int` of the flexible array at 4 of the `struct
/// bpf_testmod_struct_arg_3` its argument points to, a probe load of a BTF
/// pointer, into the `int` global `t6`; each returns 0.
/// `prog_tests/tracing_struct.c` states `ASSERT_OK_PTR(skel,
/// "tracing_struct__open_and_load")`: the kernel loads the thirteen
/// programs.
const _: () = {
    #[inline(always)]
    fn slot<
        const N: usize,
        const PROG_TYPE: u32,
        const EXPECTED_ATTACH_TYPE: u32,
    >(
        context: &BpfRawTracepointArgs<N, PROG_TYPE, EXPECTED_ATTACH_TYPE>,
        i: isize,
    ) -> u64 {
        load64(ptr::from_ref(context).cast::<u8>(), 8 * i)
    }

    #[inline(always)]
    fn int(value: u64) -> i64 {
        i64::from(low32(value).cast_signed())
    }

    #[inline(never)]
    fn test_struct_arg_1(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        t1_a_a: &mut i64,
        t1_a_b: &mut i64,
        t1_b: &mut i64,
        t1_c: &mut i64,
    ) -> u64 {
        *t1_a_a = slot(context, 0).cast_signed();
        *t1_a_b = slot(context, 1).cast_signed();
        *t1_b = int(slot(context, 2));
        *t1_c = int(slot(context, 3));
        0
    }

    #[inline(never)]
    fn test_struct_arg_2(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        t1_nregs: &mut i64,
        t1_reg0: &mut u64,
        t1_reg1: &mut u64,
        t1_reg2: &mut u64,
        t1_reg3: &mut u64,
        t1_ret: &mut i64,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        *t1_nregs = bpf_get_func_arg_cnt(ctx).cast_signed();
        bpf_get_func_arg(ctx, 0, t1_reg0);
        bpf_get_func_arg(ctx, 1, t1_reg1);
        bpf_get_func_arg(ctx, 2, t1_reg2);
        *t1_reg2 = int(*t1_reg2).cast_unsigned();
        bpf_get_func_arg(ctx, 3, t1_reg3);
        *t1_reg3 = int(*t1_reg3).cast_unsigned();
        *t1_ret = int(slot(context, 4));
        0
    }

    #[inline(never)]
    fn test_struct_arg_3(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        t2_a: &mut i64,
        t2_b_a: &mut i64,
        t2_b_b: &mut i64,
        t2_c: &mut i64,
    ) -> u64 {
        *t2_a = int(slot(context, 0));
        *t2_b_a = slot(context, 1).cast_signed();
        *t2_b_b = slot(context, 2).cast_signed();
        *t2_c = int(slot(context, 3));
        0
    }

    #[inline(never)]
    fn test_struct_arg_4(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        t2_ret: &mut i64,
    ) -> u64 {
        *t2_ret = int(slot(context, 4));
        0
    }

    #[inline(never)]
    fn test_struct_arg_5(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        t3_a: &mut i64,
        t3_b: &mut i64,
        t3_c_a: &mut i64,
        t3_c_b: &mut i64,
    ) -> u64 {
        *t3_a = int(slot(context, 0));
        *t3_b = int(slot(context, 1));
        *t3_c_a = slot(context, 2).cast_signed();
        *t3_c_b = slot(context, 3).cast_signed();
        0
    }

    #[inline(never)]
    fn test_struct_arg_6(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        t3_ret: &mut i64,
    ) -> u64 {
        *t3_ret = int(slot(context, 4));
        0
    }

    #[inline(never)]
    fn test_struct_arg_7(
        context: &BpfRawTracepointArgs<
            6,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        t4_a_a: &mut i64,
        t4_b: &mut i64,
        t4_c: &mut i64,
        t4_d: &mut i64,
        t4_e_a: &mut i64,
        t4_e_b: &mut i64,
    ) -> u64 {
        *t4_a_a = int(slot(context, 0));
        *t4_b = int(slot(context, 1));
        *t4_c = int(slot(context, 2));
        *t4_d = int(slot(context, 3));
        *t4_e_a = slot(context, 4).cast_signed();
        *t4_e_b = slot(context, 5).cast_signed();
        0
    }

    #[inline(never)]
    fn test_struct_arg_8(
        context: &BpfRawTracepointArgs<
            7,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        t4_ret: &mut i64,
    ) -> u64 {
        *t4_ret = int(slot(context, 6));
        0
    }

    #[inline(never)]
    fn test_struct_arg_9(
        _context: &BpfRawTracepointArgs<
            0,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn test_struct_arg_10(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        t5_ret: &mut i64,
    ) -> u64 {
        *t5_ret = int(slot(context, 0));
        0
    }

    #[inline(never)]
    fn test_struct_arg_11(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        t6: &mut i32,
    ) -> u64 {
        let a: *const u8 =
            ptr::with_exposed_provenance(offset(slot(context, 0)));
        let mut b0 = 0_i32;
        bpf_probe_read_kernel((&raw mut b0).cast(), 4, a.wrapping_add(4));
        *t6 = b0;
        0
    }

    #[inline(never)]
    fn test_union_arg_1(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        ut1_a_a: &mut i64,
        ut1_b: &mut i64,
        ut1_c: &mut i64,
    ) -> u64 {
        *ut1_a_a = int(slot(context, 0));
        *ut1_b = int(slot(context, 1));
        *ut1_c = int(slot(context, 2));
        0
    }

    #[inline(never)]
    fn test_union_arg_2(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        ut2_a: &mut i64,
        ut2_b_a: &mut i64,
        ut2_b_b: &mut i64,
    ) -> u64 {
        *ut2_a = int(slot(context, 0));
        *ut2_b_a = slot(context, 1).cast_signed();
        *ut2_b_b = slot(context, 2).cast_signed();
        0
    }

    holds!(
        test_struct_arg_1,
        test_struct_arg_2,
        test_struct_arg_3,
        test_struct_arg_4,
        test_struct_arg_5,
        test_struct_arg_6,
        test_struct_arg_7,
        test_struct_arg_8,
        test_struct_arg_9,
        test_struct_arg_10,
        test_union_arg_1,
        test_union_arg_2,
        => [LinuxSafe, XDP]
    );
    pending!(test_struct_arg_11 => [LinuxSafe, XDP]);
};

/// `progs/tracing_struct_many_args.c:14` to `:80`,
/// `test_struct_many_args_1` to `test_struct_many_args_6`: the `fentry`
/// and `fexit` programs of `bpf_testmod_test_struct_arg_7` to
/// `bpf_testmod_test_struct_arg_9` store each argument (the `__u64`, the
/// pointers, the `short`, `int` and `char` narrowed and sign-extended), each
/// field of the 16-byte by-value `struct bpf_testmod_struct_arg_4` (`a` 0,
/// `b` 8) and `struct bpf_testmod_struct_arg_5` (`a` 0, `b` 2, `c` 4, `d` 8),
/// two slots each, and the `int` return value into their `long` globals,
/// returning 0; the arguments past the sixth reach the program through the
/// slots the trampoline copies from the stack of the traced function.
/// `prog_tests/tracing_struct.c` states `ASSERT_OK_PTR(skel,
/// "tracing_struct_many_args__open_and_load")`: the kernel loads the six
/// programs.
const _: () = {
    #[inline(always)]
    fn slot<
        const N: usize,
        const PROG_TYPE: u32,
        const EXPECTED_ATTACH_TYPE: u32,
    >(
        context: &BpfRawTracepointArgs<N, PROG_TYPE, EXPECTED_ATTACH_TYPE>,
        i: isize,
    ) -> u64 {
        load64(ptr::from_ref(context).cast::<u8>(), 8 * i)
    }

    #[inline(always)]
    fn int(value: u64) -> i64 {
        i64::from(low32(value).cast_signed())
    }

    #[inline(always)]
    fn short(value: u64) -> i64 {
        i64::from(low16(value).cast_signed())
    }

    #[inline(always)]
    fn signed_char(value: u64) -> i64 {
        i64::from(low8(value).cast_signed())
    }

    #[inline(never)]
    fn test_struct_many_args_1(
        context: &BpfRawTracepointArgs<
            7,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        t7: [&mut i64; 7],
    ) -> u64 {
        let [t7_a, t7_b, t7_c, t7_d, t7_e, t7_f_a, t7_f_b] = t7;
        *t7_a = slot(context, 0).cast_signed();
        *t7_b = slot(context, 1).cast_signed();
        *t7_c = short(slot(context, 2));
        *t7_d = int(slot(context, 3));
        *t7_e = slot(context, 4).cast_signed();
        *t7_f_a = slot(context, 5).cast_signed();
        *t7_f_b = int(slot(context, 6));
        0
    }

    #[inline(never)]
    fn test_struct_many_args_2(
        context: &BpfRawTracepointArgs<
            8,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        t7_ret: &mut i64,
    ) -> u64 {
        *t7_ret = int(slot(context, 7));
        0
    }

    #[inline(never)]
    fn test_struct_many_args_3(
        context: &BpfRawTracepointArgs<
            8,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        t8: [&mut i64; 8],
    ) -> u64 {
        let [t8_a, t8_b, t8_c, t8_d, t8_e, t8_f_a, t8_f_b, t8_g] = t8;
        *t8_a = slot(context, 0).cast_signed();
        *t8_b = slot(context, 1).cast_signed();
        *t8_c = short(slot(context, 2));
        *t8_d = int(slot(context, 3));
        *t8_e = slot(context, 4).cast_signed();
        *t8_f_a = slot(context, 5).cast_signed();
        *t8_f_b = int(slot(context, 6));
        *t8_g = int(slot(context, 7));
        0
    }

    #[inline(never)]
    fn test_struct_many_args_4(
        context: &BpfRawTracepointArgs<
            9,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        t8_ret: &mut i64,
    ) -> u64 {
        *t8_ret = int(slot(context, 8));
        0
    }

    #[inline(never)]
    fn test_struct_many_args_5(
        context: &BpfRawTracepointArgs<
            10,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        t9: [&mut i64; 12],
    ) -> u64 {
        let [
            t9_a,
            t9_b,
            t9_c,
            t9_d,
            t9_e,
            t9_f,
            t9_g,
            t9_h_a,
            t9_h_b,
            t9_h_c,
            t9_h_d,
            t9_i,
        ] = t9;
        *t9_a = slot(context, 0).cast_signed();
        *t9_b = slot(context, 1).cast_signed();
        *t9_c = short(slot(context, 2));
        *t9_d = int(slot(context, 3));
        *t9_e = slot(context, 4).cast_signed();
        *t9_f = signed_char(slot(context, 5));
        *t9_g = short(slot(context, 6));
        *t9_h_a = signed_char(load8(ptr::from_ref(context).cast::<u8>(), 56));
        *t9_h_b = short(load16(ptr::from_ref(context).cast::<u8>(), 58));
        *t9_h_c = int(load32(ptr::from_ref(context).cast::<u8>(), 60));
        *t9_h_d = slot(context, 8).cast_signed();
        *t9_i = slot(context, 9).cast_signed();
        0
    }

    #[inline(never)]
    fn test_struct_many_args_6(
        context: &BpfRawTracepointArgs<
            11,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        t9_ret: &mut i64,
    ) -> u64 {
        *t9_ret = int(slot(context, 10));
        0
    }

    holds!(
        test_struct_many_args_2,
        test_struct_many_args_4,
        test_struct_many_args_6,
        => [LinuxSafe, XDP]
    );
    pending!(
        test_struct_many_args_1,
        test_struct_many_args_3,
        test_struct_many_args_5,
        => [LinuxSafe, XDP]
    );
};

/// `progs/tracing_struct_int128.c:9`, `test_int128_arg_fexit`: the `fexit`
/// program of `bpf_testmod_test_int128_arg` reads the slots of the argument
/// array as `unsigned long long ctx[]` and stores `(int)ctx[2]`,
/// `(long)ctx[3]` and the return value `(long)ctx[4]` into the `long`
/// globals `t_b`, `t_c` and `t_ret`, returning 0; the `__int128` first
/// argument takes the slots 0 and 1. `prog_tests/tracing_struct.c` states
/// `ASSERT_OK_PTR(skel, "tracing_struct_int128__open_and_load")`: the kernel
/// loads the program.
const _: () = {
    #[inline(never)]
    fn test_int128_arg_fexit(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        t_b: &mut i64,
        t_c: &mut i64,
        t_ret: &mut i64,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        *t_b = i64::from(low32(load64(ctx, 16)).cast_signed());
        *t_c = load64(ctx, 24).cast_signed();
        *t_ret = load64(ctx, 32).cast_signed();
        0
    }

    holds!(test_int128_arg_fexit => [LinuxSafe, XDP]);
};

/// `progs/test_vmlinux.c:7` to `:64`, `handle__tp`, `handle__raw_tp`,
/// `handle__tp_btf`, `handle__kprobe` and `handle__fentry`: the first three
/// return 0 where the syscall number (`nr` at 8 of `struct
/// syscall_trace_enter`, or the `long id` argument) differs from
/// `__NR_nanosleep` (35 on x86-64), take the `struct __kernel_timespec`
/// pointer `ts` (`args[0]` at 16, or `regs->di` at 112 of the `struct
/// pt_regs` the first argument points to, a probe load), copy `ts->tv_nsec`
/// (8) through `bpf_probe_read_user` and set their `bool` global where the
/// copy answers 0 and the value equals `MY_TV_NSEC` (1337); the `kprobe`
/// and `fentry` programs of the hrtimer function set theirs where the
/// `ktime_t` argument `tim` (`regs->si` at 104, or the slot 1) equals 1337;
/// each returns 0. `prog_tests/vmlinux.c` states `ASSERT_OK(err,
/// "test_vmlinux__load")`: the kernel loads the five programs.
#[allow(
    non_snake_case,
    reason = "the programs keep the names the kernel source gives them"
)]
const _: () = {
    #[inline(never)]
    fn handle__tp(
        context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        tp_called: &mut bool,
    ) -> u64 {
        let args = ptr::from_ref(context).cast::<u8>();
        if load64(args, 8).cast_signed() != 35 {
            return 0;
        }
        let ts: *const u8 =
            ptr::with_exposed_provenance(offset(load64(args, 16)));
        let mut tv_nsec = 0_i64;
        if bpf_probe_read_user((&raw mut tv_nsec).cast(), 8, ts.wrapping_add(8))
            .cast_signed()
            != 0
            || tv_nsec != 1337
        {
            return 0;
        }
        *tp_called = true;
        0
    }

    #[inline(never)]
    fn handle__raw_tp(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        raw_tp_called: &mut bool,
    ) -> u64 {
        let regs: *const u8 = ptr::with_exposed_provenance(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        if load64(ptr::from_ref(context).cast::<u8>(), 8).cast_signed() != 35 {
            return 0;
        }
        let mut di = 0_u64;
        bpf_probe_read_kernel(
            (&raw mut di).cast(),
            8,
            field_of(regs.cast::<kernel::PtRegs>(), field!(PtRegs, di)),
        );
        let ts: *const u8 = ptr::with_exposed_provenance(offset(di));
        let mut tv_nsec = 0_i64;
        if bpf_probe_read_user((&raw mut tv_nsec).cast(), 8, ts.wrapping_add(8))
            .cast_signed()
            != 0
            || tv_nsec != 1337
        {
            return 0;
        }
        *raw_tp_called = true;
        0
    }

    #[inline(never)]
    fn handle__tp_btf(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        tp_btf_called: &mut bool,
    ) -> u64 {
        let regs: *const u8 = ptr::with_exposed_provenance(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )));
        if load64(ptr::from_ref(context).cast::<u8>(), 8).cast_signed() != 35 {
            return 0;
        }
        let mut di = 0_u64;
        bpf_probe_read_kernel(
            (&raw mut di).cast(),
            8,
            field_of(regs.cast::<kernel::PtRegs>(), field!(PtRegs, di)),
        );
        let ts: *const u8 = ptr::with_exposed_provenance(offset(di));
        let mut tv_nsec = 0_i64;
        if bpf_probe_read_user((&raw mut tv_nsec).cast(), 8, ts.wrapping_add(8))
            .cast_signed()
            != 0
            || tv_nsec != 1337
        {
            return 0;
        }
        *tp_btf_called = true;
        0
    }

    #[inline(never)]
    fn handle__kprobe(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        kprobe_called: &mut bool,
    ) -> u64 {
        if load64(ptr::from_ref(context).cast::<u8>(), 104).cast_signed()
            == 1337
        {
            *kprobe_called = true;
        }
        0
    }

    #[inline(never)]
    fn handle__fentry(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        fentry_called: &mut bool,
    ) -> u64 {
        if load64(ptr::from_ref(context).cast::<u8>(), 8).cast_signed() == 1337
        {
            *fentry_called = true;
        }
        0
    }

    holds!(handle__kprobe, handle__fentry => [LinuxSafe, XDP]);
    pending!(handle__tp, handle__raw_tp, handle__tp_btf => [LinuxSafe, XDP]);
};

/// `progs/modify_return.c:8` to `:84`, `fentry_test`, `fmod_ret_test`,
/// `fexit_test`, `fentry_test2`, `fmod_ret_test2` and `fexit_test2`: each
/// program returns where the upper half of `bpf_get_current_pid_tgid()`
/// differs from the global `test_pid` (0, or the `int` return value `ret`
/// of the `fmod_ret` programs), adds 1 to the `static` global `sequence`
/// (`sequence2`), and stores into its `__u64` global whether `sequence`
/// stands at 1, at 2 with `ret` 0, or at 3 with `ret` equal to the global
/// `input_retval` where it stands nonzero and to 4 (29 for the second
/// function) otherwise; the `fmod_ret` programs return `input_retval`, the
/// others 0. `prog_tests/modify_return.c` states `ASSERT_OK_PTR(skel,
/// "skel_load")` on `modify_return__open_and_load()`: the kernel loads the
/// six programs.
const _: () = {
    #[inline(never)]
    fn fentry_test(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test_pid: &u32,
        sequence: &mut i32,
        fentry_result: &mut u64,
        pid_tgid: u64,
    ) -> u64 {
        if pid_tgid >> 32 != u64::from(*test_pid) {
            return 0;
        }
        *sequence = sequence.wrapping_add(1);
        *fentry_result = u64::from(*sequence == 1);
        0
    }

    #[inline(never)]
    fn fmod_ret_test(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_MODIFY_RETURN,
        >,
        test_pid: &u32,
        input_retval: &i32,
        sequence: &mut i32,
        fmod_ret_result: &mut u64,
        pid_tgid: u64,
    ) -> u64 {
        let ret = low32(load64(ptr::from_ref(context).cast::<u8>(), 16))
            .cast_signed();
        if pid_tgid >> 32 != u64::from(*test_pid) {
            return i64::from(ret).cast_unsigned();
        }
        *sequence = sequence.wrapping_add(1);
        *fmod_ret_result = u64::from(*sequence == 2 && ret == 0);
        i64::from(*input_retval).cast_unsigned()
    }

    #[inline(never)]
    fn fexit_test(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test_pid: &u32,
        input_retval: &i32,
        sequence: &mut i32,
        fexit_result: &mut u64,
        pid_tgid: u64,
    ) -> u64 {
        let ret = low32(load64(ptr::from_ref(context).cast::<u8>(), 16))
            .cast_signed();
        if pid_tgid >> 32 != u64::from(*test_pid) {
            return 0;
        }
        *sequence = sequence.wrapping_add(1);
        if *input_retval != 0 {
            *fexit_result = u64::from(*sequence == 3 && ret == *input_retval);
        } else {
            *fexit_result = u64::from(*sequence == 3 && ret == 4);
        }
        0
    }

    #[inline(never)]
    fn fentry_test2(
        _context: &BpfRawTracepointArgs<
            7,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test_pid: &u32,
        sequence2: &mut i32,
        fentry_result2: &mut u64,
        pid_tgid: u64,
    ) -> u64 {
        if pid_tgid >> 32 != u64::from(*test_pid) {
            return 0;
        }
        *sequence2 = sequence2.wrapping_add(1);
        *fentry_result2 = u64::from(*sequence2 == 1);
        0
    }

    #[inline(never)]
    fn fmod_ret_test2(
        context: &BpfRawTracepointArgs<
            8,
            BPF_PROG_TYPE_TRACING,
            BPF_MODIFY_RETURN,
        >,
        test_pid: &u32,
        input_retval: &i32,
        sequence2: &mut i32,
        fmod_ret_result2: &mut u64,
        pid_tgid: u64,
    ) -> u64 {
        let ret = low32(load64(ptr::from_ref(context).cast::<u8>(), 56))
            .cast_signed();
        if pid_tgid >> 32 != u64::from(*test_pid) {
            return i64::from(ret).cast_unsigned();
        }
        *sequence2 = sequence2.wrapping_add(1);
        *fmod_ret_result2 = u64::from(*sequence2 == 2 && ret == 0);
        i64::from(*input_retval).cast_unsigned()
    }

    #[inline(never)]
    fn fexit_test2(
        context: &BpfRawTracepointArgs<
            8,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test_pid: &u32,
        input_retval: &i32,
        sequence2: &mut i32,
        fexit_result2: &mut u64,
        pid_tgid: u64,
    ) -> u64 {
        let ret = low32(load64(ptr::from_ref(context).cast::<u8>(), 56))
            .cast_signed();
        if pid_tgid >> 32 != u64::from(*test_pid) {
            return 0;
        }
        *sequence2 = sequence2.wrapping_add(1);
        if *input_retval != 0 {
            *fexit_result2 = u64::from(*sequence2 == 3 && ret == *input_retval);
        } else {
            *fexit_result2 = u64::from(*sequence2 == 3 && ret == 29);
        }
        0
    }

    holds!(
        fentry_test,
        fmod_ret_test,
        fexit_test,
        fentry_test2,
        fmod_ret_test2,
        fexit_test2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_overhead.c:7` to `:30`, `prog1` to `prog5`: the `kprobe`
/// program of `__set_task_comm` returns whether its first argument
/// (`regs->di` at 112 of `struct pt_regs`) stands null, the `kretprobe`
/// returns the `int` return value (`regs->ax` at 80), the `raw_tp` program
/// of `task_rename` returns whether `ctx->args[0]` stands null, and the
/// `fentry` and `fexit` programs return 0. `prog_tests/test_overhead.c`
/// states `CHECK(err, "obj_load", "err %d\n", err)` on `bpf_object__load`:
/// the kernel loads the five programs.
const _: () = {
    #[inline(never)]
    fn prog1(context: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        u64::from(load64(ptr::from_ref(context).cast::<u8>(), 112) == 0)
    }

    #[inline(never)]
    fn prog2(context: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        i64::from(
            low32(load64(ptr::from_ref(context).cast::<u8>(), 80))
                .cast_signed(),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn prog3(
        context: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        u64::from(load64(ptr::from_ref(context).cast::<u8>(), 0) == 0)
    }

    #[inline(never)]
    fn prog4(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn prog5(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
    ) -> u64 {
        0
    }

    holds!(prog1, prog2, prog3, prog4, prog5 => [LinuxSafe, XDP]);
};

/// `progs/test_trampoline_count.c:7` to `:21`, `fentry_test`,
/// `fmod_ret_test` and `fexit_test`: the `fentry`, `fmod_ret` and `fexit`
/// programs of `bpf_testmod_trampoline_count_test` return 0.
/// `prog_tests/trampoline_count.c` states `ASSERT_OK(err, "obj_load")` on
/// `bpf_object__load` for each program it loads: the kernel loads the three
/// programs.
const _: () = {
    #[inline(never)]
    fn fentry_test(
        _context: &BpfRawTracepointArgs<
            0,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn fmod_ret_test(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_MODIFY_RETURN,
        >,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn fexit_test(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
    ) -> u64 {
        0
    }

    holds!(fentry_test, fmod_ret_test, fexit_test => [LinuxSafe, XDP]);
};

/// `progs/test_bpf_cookie.c:21` to `:112`, `handle_kprobe`,
/// `handle_kretprobe`, `handle_uprobe`, `handle_uretprobe`, `handle_tp1`,
/// `handle_tp2`, `handle_tp3`, `handle_pe`, `handle_raw_tp`,
/// `handle_tp_btf`, `fentry_test1`, `fexit_test1`, `fmod_ret_test` and
/// `test_int_hook`: each program hands its context and its `__u64` global
/// to the `static` function `update`, which returns where the global
/// `my_tid` differs from the low half of `bpf_get_current_pid_tgid()` and
/// otherwise ors `bpf_get_attach_cookie(ctx)` into the global; `handle_tp3`
/// returns 1, `fmod_ret_test` 1234, and the `lsm/file_mprotect` program
/// `test_int_hook` returns its `int` argument `ret` (slot 3) where `my_tid`
/// differs and `-EPERM` (-1) after `update`; the others return 0.
/// `prog_tests/bpf_cookie.c` states `ASSERT_OK_PTR(skel, "skel_open")` on
/// `test_bpf_cookie__open_and_load()`: the kernel loads the fourteen
/// programs.
const _: () = {
    #[inline(always)]
    fn update<C>(ctx: *const C, my_tid: &i32, res: &mut u64, pid_tgid: u64) {
        if my_tid.cast_unsigned() != low32(pid_tgid) {
            return;
        }
        *res |= bpf_get_attach_cookie(ctx.cast());
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro handle($($name:ident($res:ident): $context:ty => $ret:expr;)+) {
        $(
            #[inline(never)]
            fn $name(
                context: &$context,
                my_tid: &i32,
                $res: &mut u64,
                pid_tgid: u64,
            ) -> u64 {
                update(ptr::from_ref(context), my_tid, $res, pid_tgid);
                $ret
            }
        )+
    }

    handle!(
        handle_kprobe(kprobe_res): PtRegs<BPF_PROG_TYPE_KPROBE> => 0;
        handle_kretprobe(kretprobe_res): PtRegs<BPF_PROG_TYPE_KPROBE> => 0;
        handle_uprobe(uprobe_res): PtRegs<BPF_PROG_TYPE_KPROBE> => 0;
        handle_uretprobe(uretprobe_res): PtRegs<BPF_PROG_TYPE_KPROBE> => 0;
        handle_tp1(tp_res): TraceEntry<BPF_PROG_TYPE_TRACEPOINT> => 0;
        handle_tp2(tp_res): TraceEntry<BPF_PROG_TYPE_TRACEPOINT> => 0;
        handle_tp3(tp_res): TraceEntry<BPF_PROG_TYPE_TRACEPOINT> => 1;
        handle_pe(pe_res): BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT> => 0;
        handle_raw_tp(raw_tp_res):
            BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT> => 0;
        handle_tp_btf(tp_btf_res):
            BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_RAW_TP> => 0;
        fentry_test1(fentry_res):
            BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY> => 0;
        fexit_test1(fexit_res):
            BpfRawTracepointArgs<2, BPF_PROG_TYPE_TRACING, BPF_TRACE_FEXIT> => 0;
        fmod_ret_test(fmod_ret_res):
            BpfRawTracepointArgs<3, BPF_PROG_TYPE_TRACING, BPF_MODIFY_RETURN>
            => 1234;
    );

    #[inline(never)]
    fn test_int_hook(
        context: &BpfRawTracepointArgs<4, BPF_PROG_TYPE_LSM, BPF_LSM_MAC>,
        my_tid: &i32,
        lsm_res: &mut u64,
        pid_tgid: u64,
    ) -> u64 {
        let ret = low32(load64(ptr::from_ref(context).cast::<u8>(), 24))
            .cast_signed();
        if my_tid.cast_unsigned() != low32(pid_tgid) {
            return i64::from(ret).cast_unsigned();
        }
        update(ptr::from_ref(context), my_tid, lsm_res, pid_tgid);
        i64::from(-1_i32).cast_unsigned()
    }

    holds!(
        handle_kprobe,
        handle_kretprobe,
        handle_uprobe,
        handle_uretprobe,
        handle_tp1,
        handle_tp2,
        handle_tp3,
        handle_pe,
        handle_raw_tp,
        handle_tp_btf,
        fentry_test1,
        fexit_test1,
        fmod_ret_test,
        test_int_hook,
        => [LinuxSafe, XDP]
    );
};

/// `progs/fsession_test.c:4` to `:137`, `test1` to `test11`: the
/// `fsession` programs `test1` to `test5` of `bpf_fentry_test1`,
/// `bpf_fentry_test3`, `bpf_fentry_test4`, `bpf_fentry_test5` and
/// `bpf_fentry_test7` read their arguments and the `int` return value from
/// the slot past them (0 at the entry), and store whether they match the
/// values the test function passes into `testN_entry_result` where
/// `bpf_session_is_return(ctx)` answers false and into `testN_exit_result`
/// otherwise (`test5` where its pointer argument stands null); `test6`
/// stores whether `bpf_get_func_ip(ctx)` answers the `__ksym` address of
/// `bpf_fentry_test1`; `test7` and `test8` write `0xAAAABBBBCCCCDDDD` and
/// `0x1111222233334444` into the 8 bytes `bpf_session_cookie(ctx)` answers
/// at the entry and store whether the cookie holds them at the entry and the
/// return; `test9` writes `0x123456` at the entry and checks it at the
/// return; the `fexit` program `test10` and the `fentry` program `test11`
/// store whether `a` and `ret` match; each returns 0.
/// `prog_tests/fsession_test.c` states `ASSERT_OK(err,
/// "fsession_test__load")` past the skip for `-EOPNOTSUPP`: the kernel loads
/// the eleven programs.
const _: () = {
    #[inline(always)]
    fn slot<
        const N: usize,
        const PROG_TYPE: u32,
        const EXPECTED_ATTACH_TYPE: u32,
    >(
        context: &BpfRawTracepointArgs<N, PROG_TYPE, EXPECTED_ATTACH_TYPE>,
        i: isize,
    ) -> u64 {
        load64(ptr::from_ref(context).cast::<u8>(), 8 * i)
    }

    #[inline(always)]
    fn int(value: u64) -> i32 {
        low32(value).cast_signed()
    }

    #[inline(never)]
    fn test1(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FSESSION,
        >,
        test1_entry_result: &mut u64,
        test1_exit_result: &mut u64,
    ) -> u64 {
        let a = int(slot(context, 0));
        let ret = int(slot(context, 1));
        let is_exit =
            bpf_session_is_return(ptr::from_ref(context).cast::<u8>()) != 0;
        if !is_exit {
            *test1_entry_result = u64::from(a == 1 && ret == 0);
            return 0;
        }
        *test1_exit_result = u64::from(a == 1 && ret == 2);
        0
    }

    #[inline(never)]
    fn test2(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FSESSION,
        >,
        test2_entry_result: &mut u64,
        test2_exit_result: &mut u64,
    ) -> u64 {
        let a = low8(slot(context, 0)).cast_signed();
        let b = int(slot(context, 1));
        let c = slot(context, 2);
        let ret = int(slot(context, 3));
        let is_exit =
            bpf_session_is_return(ptr::from_ref(context).cast::<u8>()) != 0;
        if !is_exit {
            *test2_entry_result =
                u64::from(a == 4 && b == 5 && c == 6 && ret == 0);
            return 0;
        }
        *test2_exit_result = u64::from(a == 4 && b == 5 && c == 6 && ret == 15);
        0
    }

    #[inline(never)]
    fn test3(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FSESSION,
        >,
        test3_entry_result: &mut u64,
        test3_exit_result: &mut u64,
    ) -> u64 {
        let a = slot(context, 0);
        let b = low8(slot(context, 1)).cast_signed();
        let c = int(slot(context, 2));
        let d = slot(context, 3);
        let ret = int(slot(context, 4));
        let is_exit =
            bpf_session_is_return(ptr::from_ref(context).cast::<u8>()) != 0;
        if !is_exit {
            *test3_entry_result =
                u64::from(a == 7 && b == 8 && c == 9 && d == 10 && ret == 0);
            return 0;
        }
        *test3_exit_result =
            u64::from(a == 7 && b == 8 && c == 9 && d == 10 && ret == 34);
        0
    }

    #[inline(never)]
    fn test4(
        context: &BpfRawTracepointArgs<
            6,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FSESSION,
        >,
        test4_entry_result: &mut u64,
        test4_exit_result: &mut u64,
    ) -> u64 {
        let a = slot(context, 0);
        let b = slot(context, 1);
        let c = low16(slot(context, 2)).cast_signed();
        let d = int(slot(context, 3));
        let e = slot(context, 4);
        let ret = int(slot(context, 5));
        let is_exit =
            bpf_session_is_return(ptr::from_ref(context).cast::<u8>()) != 0;
        if !is_exit {
            *test4_entry_result = u64::from(
                a == 11 && b == 12 && c == 13 && d == 14 && e == 15 && ret == 0,
            );
            return 0;
        }
        *test4_exit_result = u64::from(
            a == 11 && b == 12 && c == 13 && d == 14 && e == 15 && ret == 65,
        );
        0
    }

    #[inline(never)]
    fn test5(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FSESSION,
        >,
        test5_entry_result: &mut u64,
        test5_exit_result: &mut u64,
    ) -> u64 {
        let arg = slot(context, 0);
        let ret = int(slot(context, 1));
        let is_exit =
            bpf_session_is_return(ptr::from_ref(context).cast::<u8>()) != 0;
        if !is_exit {
            if arg == 0 {
                *test5_entry_result = u64::from(ret == 0);
            }
            return 0;
        }
        if arg == 0 {
            *test5_exit_result = 1;
        }
        0
    }

    #[inline(never)]
    fn test6(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FSESSION,
        >,
        bpf_fentry_test1: *const u8,
        test6_entry_result: &mut u64,
        test6_exit_result: &mut u64,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let addr = bpf_get_func_ip(ctx);
        if bpf_session_is_return(ctx) != 0 {
            *test6_exit_result = u64::from(addr == address(bpf_fentry_test1));
        } else {
            *test6_entry_result = u64::from(addr == address(bpf_fentry_test1));
        }
        0
    }

    #[inline(never)]
    fn test7(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FSESSION,
        >,
        test7_entry_ok: &mut u64,
        test7_exit_ok: &mut u64,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let cookie = bpf_session_cookie(ctx).cast::<u8>();
        if !(bpf_session_is_return(ctx) != 0) {
            store64(cookie, 0, 0xAAAABBBBCCCCDDDD);
            *test7_entry_ok =
                u64::from(load64(cookie, 0) == 0xAAAABBBBCCCCDDDD);
            return 0;
        }
        *test7_exit_ok = u64::from(load64(cookie, 0) == 0xAAAABBBBCCCCDDDD);
        0
    }

    #[inline(never)]
    fn test8(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FSESSION,
        >,
        test8_entry_ok: &mut u64,
        test8_exit_ok: &mut u64,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let cookie = bpf_session_cookie(ctx).cast::<u8>();
        if !(bpf_session_is_return(ctx) != 0) {
            store64(cookie, 0, 0x1111222233334444);
            *test8_entry_ok =
                u64::from(load64(cookie, 0) == 0x1111222233334444);
            return 0;
        }
        *test8_exit_ok = u64::from(load64(cookie, 0) == 0x1111222233334444);
        0
    }

    #[inline(never)]
    fn test9(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FSESSION,
        >,
        test9_entry_result: &mut u64,
        test9_exit_result: &mut u64,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let a = int(slot(context, 0));
        let ret = int(slot(context, 1));
        let cookie = bpf_session_cookie(ctx).cast::<u8>();
        if !(bpf_session_is_return(ctx) != 0) {
            *test9_entry_result = u64::from(a == 1 && ret == 0);
            store64(cookie, 0, 0x123456);
            return 0;
        }
        *test9_exit_result =
            u64::from(a == 1 && ret == 2 && load64(cookie, 0) == 0x123456);
        0
    }

    #[inline(never)]
    fn test10(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        test10_result: &mut u64,
    ) -> u64 {
        *test10_result =
            u64::from(int(slot(context, 0)) == 1 && int(slot(context, 1)) == 2);
        0
    }

    #[inline(never)]
    fn test11(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        test11_result: &mut u64,
    ) -> u64 {
        *test11_result = u64::from(int(slot(context, 0)) == 1);
        0
    }

    holds!(
        test1,
        test2,
        test3,
        test4,
        test5,
        test7,
        test8,
        test9,
        test10,
        test11,
        => [LinuxSafe, XDP]
    );
    pending!(test6 => [LinuxSafe, XDP]);
};

/// `progs/kprobe_multi.c:63` to `:133`, `trigger`, `test_kprobe`,
/// `test_kretprobe`, `test_kprobe_manual`, `test_kretprobe_manual`,
/// `test_kprobe_testmod` and `test_kretprobe_testmod`: `trigger` returns 0;
/// the `kprobe.multi` and `kretprobe.multi` programs hand their context to
/// the `static` function `kprobe_multi_check` (`kprobe_multi_testmod_check`),
/// which returns where the upper half of `bpf_get_current_pid_tgid()`
/// differs from the global `pid`, takes the cookie of
/// `bpf_get_attach_cookie(ctx)` where the global `test_cookie` stands set
/// (0 otherwise) and the address of `bpf_get_func_ip(ctx)`, and sets the
/// `kprobe_testN_result` or `kretprobe_testN_result` global of the
/// `__ksym` function `bpf_fentry_testN` (`bpf_testmod_fentry_testN`) the
/// address names, where `test_cookie` stands clear or the cookie matches
/// (1, 7, 2, 3, 4, 5, 6, 8 at the entry and 8, 2, 7, 6, 5, 4, 3, 1 at the
/// return); each returns 0. `prog_tests/kprobe_multi_test.c` and
/// `prog_tests/kprobe_multi_testmod_test.c` state `ASSERT_OK_PTR(skel,
/// "kprobe_multi__open_and_load")` and `ASSERT_OK_PTR(skel,
/// "fentry_raw_skel_load")` on `kprobe_multi__open_and_load()`: the kernel
/// loads the seven programs.
const _: () = {
    const ENTRY: [u64; 8] = [1, 7, 2, 3, 4, 5, 6, 8];
    const RETURN: [u64; 8] = [8, 2, 7, 6, 5, 4, 3, 1];

    #[inline(always)]
    fn kprobe_multi_check(
        ctx: *const PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>,
        is_return: bool,
        pid: &i32,
        test_cookie: &bool,
        bpf_fentry_test: [*const u8; 8],
        kprobe_test_result: [&mut u64; 8],
        kretprobe_test_result: [&mut u64; 8],
        pid_tgid: u64,
    ) {
        let ctx = ctx.cast::<u8>();
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return;
        }
        let cookie = if *test_cookie {
            bpf_get_attach_cookie(ctx)
        } else {
            0
        };
        let addr = bpf_get_func_ip(ctx);
        let (results, cookies) = if is_return {
            (kretprobe_test_result, RETURN)
        } else {
            (kprobe_test_result, ENTRY)
        };
        for ((result, function), expected) in
            results.into_iter().zip(bpf_fentry_test).zip(cookies)
        {
            if addr == address(function)
                && (!*test_cookie || cookie == expected)
            {
                *result = 1;
            }
        }
    }

    #[inline(always)]
    fn kprobe_multi_testmod_check(
        ctx: *const PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>,
        is_return: bool,
        pid: &i32,
        bpf_testmod_fentry_test: [*const u8; 3],
        kprobe_testmod_test_result: [&mut u64; 3],
        kretprobe_testmod_test_result: [&mut u64; 3],
        pid_tgid: u64,
    ) {
        let ctx = ctx.cast::<u8>();
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return;
        }
        let addr = bpf_get_func_ip(ctx);
        let results = if is_return {
            kretprobe_testmod_test_result
        } else {
            kprobe_testmod_test_result
        };
        for (result, function) in
            results.into_iter().zip(bpf_testmod_fentry_test)
        {
            if addr == address(function) {
                *result = 1;
            }
        }
    }

    #[inline(never)]
    fn trigger(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro multi($($name:ident => $is_return:literal;)+) {
        $(
            #[inline(never)]
            fn $name(
                context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>,
                pid: &i32,
                test_cookie: &bool,
                bpf_fentry_test: [*const u8; 8],
                kprobe_test_result: [&mut u64; 8],
                kretprobe_test_result: [&mut u64; 8],
                pid_tgid: u64,
            ) -> u64 {
                kprobe_multi_check(
                    ptr::from_ref(context),
                    $is_return,
                    pid,
                    test_cookie,
                    bpf_fentry_test,
                    kprobe_test_result,
                    kretprobe_test_result,
                    pid_tgid,
                );
                0
            }
        )+
    }

    multi!(
        test_kprobe => false;
        test_kretprobe => true;
        test_kprobe_manual => false;
        test_kretprobe_manual => true;
    );

    #[inline(never)]
    fn test_kprobe_testmod(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>,
        pid: &i32,
        bpf_testmod_fentry_test: [*const u8; 3],
        kprobe_testmod_test_result: [&mut u64; 3],
        kretprobe_testmod_test_result: [&mut u64; 3],
        pid_tgid: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        kprobe_multi_testmod_check(
            context.cast(),
            false,
            pid,
            bpf_testmod_fentry_test,
            kprobe_testmod_test_result,
            kretprobe_testmod_test_result,
            pid_tgid,
        );
        0
    }

    #[inline(never)]
    fn test_kretprobe_testmod(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>,
        pid: &i32,
        bpf_testmod_fentry_test: [*const u8; 3],
        kprobe_testmod_test_result: [&mut u64; 3],
        kretprobe_testmod_test_result: [&mut u64; 3],
        pid_tgid: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        kprobe_multi_testmod_check(
            context.cast(),
            true,
            pid,
            bpf_testmod_fentry_test,
            kprobe_testmod_test_result,
            kretprobe_testmod_test_result,
            pid_tgid,
        );
        0
    }

    holds!(trigger => [LinuxSafe, XDP]);
    pending!(
        test_kprobe,
        test_kretprobe,
        test_kprobe_manual,
        test_kretprobe_manual,
        test_kprobe_testmod,
        test_kretprobe_testmod,
        => [LinuxSafe, XDP]
    );
};

/// `progs/kprobe_multi_empty.c:9`, `test_kprobe_empty`, and
/// `progs/kprobe_multi_override.c:9` and `:18`, `test_override` and
/// `test_kprobe_override`: the empty `kprobe.multi` program returns 0; the
/// `kprobe.multi` and `kprobe` programs return 0 where the upper half of
/// `bpf_get_current_pid_tgid()` differs from the global `pid` and otherwise
/// call `bpf_override_return(ctx, 123)` and return 0.
/// `prog_tests/kprobe_multi_test.c` states `ASSERT_OK_PTR(skel,
/// "kprobe_multi_empty__open_and_load")` on
/// `kprobe_multi_empty__open_and_load()` and on
/// `kprobe_multi_override__open_and_load()`: the kernel loads the three
/// programs.
const _: () = {
    #[inline(never)]
    fn test_kprobe_empty(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn test_override(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>,
        pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        bpf_override_return(context, 123);
        0
    }

    #[inline(never)]
    fn test_kprobe_override(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        bpf_override_return(context, 123);
        0
    }

    holds!(test_kprobe_empty, test_override, test_kprobe_override => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/kprobe_multi_session.c:49` to `:67`, `trigger`, `test_kprobe` and
/// `test_kprobe_syms`: `trigger` returns 0; the `kprobe.session` programs
/// return through the `static` function `session_check`, which returns 1
/// where the upper half of `bpf_get_current_pid_tgid()` differs from the
/// global `pid`, adds 1 to the element of the global `__u64
/// kprobe_session_result[8]` whose `__ksym` function `bpf_fentry_test1` to
/// `bpf_fentry_test8` (a frame array of the eight addresses) equals the
/// address of `bpf_get_func_ip(ctx)`, and returns 1 for the addresses of
/// `bpf_fentry_test5` to `bpf_fentry_test8` and 0 otherwise.
/// `prog_tests/kprobe_multi_test.c` states `ASSERT_OK_PTR(skel,
/// "kprobe_multi_session__open_and_load")`: the kernel loads the three
/// programs.
const _: () = {
    #[inline(always)]
    fn session_check(
        ctx: *const PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_SESSION>,
        pid: &i32,
        kfuncs: [*const u8; 8],
        kprobe_session_result: &mut [u64; 8],
        pid_tgid: u64,
    ) -> u64 {
        let ctx = ctx.cast::<u8>();
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 1;
        }
        let addr = bpf_get_func_ip(ctx);
        let mut i: u32 = 0;
        while i < 8 {
            if address(kfuncs[offset(u64::from(i))]) == addr {
                kprobe_session_result[offset(u64::from(i))] += 1;
                break;
            }
            i += 1;
        }
        if addr == address(kfuncs[4])
            || addr == address(kfuncs[5])
            || addr == address(kfuncs[6])
            || addr == address(kfuncs[7])
        {
            return 1;
        }
        0
    }

    #[inline(never)]
    fn trigger(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn test_kprobe(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_SESSION>,
        pid: &i32,
        kfuncs: [*const u8; 8],
        kprobe_session_result: &mut [u64; 8],
        pid_tgid: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        session_check(
            context.cast(),
            pid,
            kfuncs,
            kprobe_session_result,
            pid_tgid,
        )
    }

    #[inline(never)]
    fn test_kprobe_syms(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_SESSION>,
        pid: &i32,
        kfuncs: [*const u8; 8],
        kprobe_session_result: &mut [u64; 8],
        pid_tgid: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        session_check(
            context.cast(),
            pid,
            kfuncs,
            kprobe_session_result,
            pid_tgid,
        )
    }

    holds!(trigger => [LinuxSafe, XDP]);
    pending!(test_kprobe, test_kprobe_syms => [LinuxSafe, XDP]);
};

/// `progs/kprobe_multi_session_cookie.c:9` to `:40`, `trigger` and
/// `test_kprobe_1` to `test_kprobe_3`: `trigger` returns 0; each
/// `kprobe.session` program of `bpf_fentry_test1` returns through the
/// `static` function `check_cookie` with its value 1, 2 or 3, which returns
/// 1 where the upper half of `bpf_get_current_pid_tgid()` differs from the
/// global `pid`, and otherwise stores the value into the 8 bytes
/// `bpf_session_cookie(ctx)` answers at the entry and, at the return, stores
/// into its `test_kprobe_N_result` global the value where the cookie holds
/// it and 0 otherwise, returning 0. `prog_tests/kprobe_multi_test.c`
/// states `ASSERT_OK_PTR(skel, "fentry_raw_skel_load")` on
/// `kprobe_multi_session_cookie__open_and_load()`: the kernel loads the four
/// programs.
const _: () = {
    #[inline(always)]
    fn check_cookie(
        ctx: *const PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_SESSION>,
        val: u64,
        result: &mut u64,
        pid: &i32,
        pid_tgid: u64,
    ) -> u64 {
        let ctx = ctx.cast::<u8>();
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 1;
        }
        let cookie = bpf_session_cookie(ctx).cast::<u8>();
        if bpf_session_is_return(ctx) != 0 {
            *result = if load64(cookie, 0) == val { val } else { 0 };
        } else {
            store64(cookie, 0, val);
        }
        0
    }

    #[inline(never)]
    fn trigger(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn test_kprobe_1(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_SESSION>,
        pid: &i32,
        test_kprobe_1_result: &mut u64,
        pid_tgid: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        check_cookie(context.cast(), 1, test_kprobe_1_result, pid, pid_tgid)
    }

    #[inline(never)]
    fn test_kprobe_2(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_SESSION>,
        pid: &i32,
        test_kprobe_2_result: &mut u64,
        pid_tgid: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        check_cookie(context.cast(), 2, test_kprobe_2_result, pid, pid_tgid)
    }

    #[inline(never)]
    fn test_kprobe_3(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_SESSION>,
        pid: &i32,
        test_kprobe_3_result: &mut u64,
        pid_tgid: u64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        check_cookie(context.cast(), 3, test_kprobe_3_result, pid, pid_tgid)
    }

    holds!(trigger, test_kprobe_1, test_kprobe_2, test_kprobe_3 => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/kprobe_multi_sleepable.c:10` and `:21`,
/// `handle_kprobe_multi_sleepable` and `fentry`: the `kprobe.multi`
/// program, which the loader marks `BPF_F_SLEEPABLE`, copies 4 bytes from
/// the global user pointer `user_ptr` into the frame `int a` through
/// `bpf_copy_from_user` and returns the answer; the `fentry` program returns
/// 0. `prog_tests/kprobe_multi_test.c` states `ASSERT_OK(err,
/// "sleep_skel_load")` on `kprobe_multi_sleepable__load` (the sleepable
/// `kprobe.multi` program then fails at attach, `fail_9`): the kernel loads
/// both programs.
const _: () = {
    #[inline(never)]
    fn handle_kprobe_multi_sleepable(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>,
        user_ptr: &u64,
    ) -> u64 {
        sleepable();
        let mut a = MaybeUninit::<i32>::uninit();
        let err = bpf_copy_from_user(
            a.as_mut_ptr().cast(),
            4,
            ptr::with_exposed_provenance(offset(*user_ptr)),
        )
        .cast_signed();
        i64::from(low32(err.cast_unsigned()).cast_signed()).cast_unsigned()
    }

    #[inline(never)]
    fn fentry(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        0
    }

    holds!(handle_kprobe_multi_sleepable, fentry => [LinuxSafe, XDP]);
};

/// `progs/test_raw_tp_test_run.c:9`, `rename`: the `raw_tp/task_rename`
/// program adds 1 to the global `count` and, where its arguments `task`
/// (slot 0) and `comm` (slot 1) equal `0x1234` and `0x5678`, stores
/// `bpf_get_smp_processor_id()` into the global `on_cpu` and returns their
/// sum, returning 0 otherwise. `prog_tests/raw_tp_test_run.c` states
/// `ASSERT_OK_PTR(skel, "skel_open")` on
/// `test_raw_tp_test_run__open_and_load()`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn rename(
        context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        count: &mut u32,
        on_cpu: &mut u32,
    ) -> u64 {
        let task = load64(ptr::from_ref(context).cast::<u8>(), 0);
        let comm = load64(ptr::from_ref(context).cast::<u8>(), 8);
        *count = count.wrapping_add(1);
        if task == 0x1234 && comm == 0x5678 {
            *on_cpu = low32(bpf_get_smp_processor_id());
            return i64::from(low32(task.wrapping_add(comm)).cast_signed())
                .cast_unsigned();
        }
        0
    }

    holds!(rename => [LinuxSafe, XDP]);
};

/// `progs/test_perf_link.c:10` and `progs/test_perf_skip.c:9`, `handler` of
/// each: the first `perf_event` program adds 1 to the global `run_cnt`
/// with the plain atomic and returns 0; the second returns whether the
/// global `ip` differs from `PT_REGS_IP(&data->regs)` (`ip` at 128 of the
/// `struct pt_regs` at 0 of `struct bpf_perf_event_data`).
/// `prog_tests/perf_link.c` and `prog_tests/perf_skip.c` state
/// `ASSERT_OK_PTR(skel, "skel_load")` on their `__open_and_load`: the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn handler(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        run_cnt: &AtomicU32,
    ) -> u64 {
        run_cnt.fetch_add(1, Relaxed);
        0
    }

    holds!(handler => [LinuxSafe, XDP]);
};

const _: () = {
    #[inline(never)]
    fn handler(
        context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        ip: &u64,
    ) -> u64 {
        u64::from(*ip != load64(ptr::from_ref(context).cast::<u8>(), 128))
    }

    holds!(handler => [LinuxSafe, XDP]);
};

/// `progs/test_tracepoint.c:24`, `oncpu`: the
/// `tracepoint/sched/sched_switch` program returns 0.
/// `prog_tests/task_fd_query_tp.c` states `CHECK(err, "bpf_prog_test_load",
/// "err %d errno %d\n", err, errno)` on `bpf_prog_test_load` of
/// `test_tracepoint.bpf.o`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn oncpu(_context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>) -> u64 {
        0
    }

    holds!(oncpu => [LinuxSafe, XDP]);
};

/// `progs/test_tc_bpf.c:10` and `:16`, `cls` and `pkt_ptr`: the `tc`
/// program returns 0; the `tcx/ingress` program takes the IPv4 header at
/// `data + sizeof(struct ethhdr)` (14) and returns 1 where its end
/// (`iph + 1`, 20 bytes on) passes `data_end`, 0 otherwise.
/// `prog_tests/tc_bpf.c` states `ASSERT_OK_PTR(skel,
/// "test_tc_bpf__open_and_load")`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn cls(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        0
    }

    #[inline(never)]
    fn pkt_ptr(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
        packet: &[u8],
    ) -> u64 {
        let packet = packet.as_ptr_range();
        let iph = packet.start.wrapping_add(14);
        if address(iph.wrapping_add(20)).cast_signed()
            > address(packet.end).cast_signed()
        {
            return 1;
        }
        0
    }

    holds!(cls => [LinuxSafe, XDP]);
    pending!(pkt_ptr => [LinuxSafe, XDP]);
};

/// `progs/test_link_pinning.c:9` and `:16`, `raw_tp_prog` and `tp_btf_prog`,
/// and `progs/test_autoattach.c:9` and `:16`, `prog1` and `prog2`: the
/// `raw_tp/sys_enter` and `tp_btf/sys_enter` programs store the global
/// `in` into the global `out`, and the `raw_tp` programs of `sys_enter`
/// and `sys_exit` set the `bool` globals `prog1_called` and `prog2_called`,
/// each returning 0. `prog_tests/link_pinning.c` loads
/// `test_link_pinning__open_and_load()` and `prog_tests/autoattach.c`
/// states `ASSERT_OK_PTR(skel, "skel_open_and_load")` on
/// `test_autoattach__open_and_load()`: the kernel loads the four programs.
const _: () = {
    #[inline(never)]
    fn raw_tp_prog(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        input: &i32,
        out: &mut i32,
    ) -> u64 {
        *out = *input;
        0
    }

    #[inline(never)]
    fn tp_btf_prog(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        input: &i32,
        out: &mut i32,
    ) -> u64 {
        *out = *input;
        0
    }

    #[inline(never)]
    fn prog1(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        prog1_called: &mut bool,
    ) -> u64 {
        *prog1_called = true;
        0
    }

    #[inline(never)]
    fn prog2(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        prog2_called: &mut bool,
    ) -> u64 {
        *prog2_called = true;
        0
    }

    holds!(raw_tp_prog, tp_btf_prog, prog1, prog2 => [LinuxSafe, XDP]);
};

/// `progs/get_smp_processor_id.c:8`, `call_bpf_get_smp_processor_id`, and
/// `progs/get_cgroup_id_kern.c:11`, `trace`: the `raw_tp` program calls
/// `bpf_get_smp_processor_id` with `r0` preset to -1 and stores `r0` into
/// the global `cpu_nr_result`, its exit returning `r0`; the
/// `tracepoint/syscalls/sys_enter_nanosleep` program stores
/// `bpf_get_current_cgroup_id()` into the global `cg_id` where the global
/// `expected_pid` equals the low half of `bpf_get_current_pid_tgid()`,
/// returning 0. `prog_tests/get_smp_processor_id.c` states
/// `ASSERT_OK_PTR(skel, "get_smp_processor_id__open_and_load")` and
/// `prog_tests/cgroup_get_current_cgroup_id.c` states `ASSERT_OK_PTR(skel,
/// "load program")`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn call_bpf_get_smp_processor_id(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        cpu_nr_result: &mut u64,
    ) -> u64 {
        let _r0 = i64::from(-1_i32).cast_unsigned();
        let r0 = bpf_get_smp_processor_id();
        *cpu_nr_result = r0;
        r0
    }

    #[inline(never)]
    fn trace(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        cg_id: &mut u64,
        expected_pid: &u64,
        pid_tgid: u64,
    ) -> u64 {
        let pid = low32(pid_tgid);
        if *expected_pid == u64::from(pid) {
            *cg_id = bpf_get_current_cgroup_id();
        }
        0
    }

    holds!(call_bpf_get_smp_processor_id, trace => [LinuxSafe, XDP]);
};

/// `progs/test_enable_stats.c:9`, `test_enable_stats`, and
/// `progs/test_time_tai.c:9`, `time_tai`: the `raw_tracepoint/sys_enter`
/// program adds 1 to the global `count` with the plain atomic and returns 0;
/// the `tc` program takes two `bpf_ktime_get_tai_ns()` readings, stores the
/// first into `tstamp` (152 of `struct __sk_buff`) and the low and high
/// halves of the second into `cb[0]` (48) and `cb[1]` (52), returning 0.
/// `prog_tests/enable_stats.c` states `CHECK(!skel, "skel_open_and_load",
/// "skeleton open/load failed\n")` and `prog_tests/time_tai.c` states
/// `ASSERT_OK_PTR(skel, "tai_open")` on their `__open_and_load`: the kernel
/// loads both programs.
const _: () = {
    #[inline(never)]
    fn test_enable_stats(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        count: &AtomicU64,
    ) -> u64 {
        count.fetch_add(1, Relaxed);
        0
    }

    #[inline(never)]
    fn time_tai(context: &mut SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let skb = ptr::from_mut(context).cast::<u8>();
        let ts1 = bpf_ktime_get_tai_ns();
        let ts2 = bpf_ktime_get_tai_ns();
        store64(skb, 152, ts1);
        store32(skb, 48, ts2 & 0xffffffff);
        store32(skb, 52, ts2 >> 32);
        0
    }

    holds!(test_enable_stats, time_tai => [LinuxSafe, XDP]);
};

/// The static helpers `bind_to_device`, `bind_reuseport` and `misc_opts` of
/// `progs/bind4_prog.c:26` to `:97` and `progs/bind6_prog.c:39` to `:110`,
/// spelled once for both objects: `bind_to_device` sets `SO_BINDTODEVICE`
/// (`SOL_SOCKET` 1, 25) to the 16-byte names `"test_sock_addr1"` and
/// `"test_sock_addr2"`, reads `SO_BINDTOIFINDEX` (62) after each into a
/// 4-byte local, sets `"nonexistent_dev"` expecting `-ENODEV` (-19), sets
/// `SO_BINDTOIFINDEX` back to the first index and sets the empty name;
/// `bind_reuseport` sets, reads, clears and reads `SO_REUSEPORT` (15);
/// `misc_opts` reads the option `opt` into `old`, sets `0xeb9f`, reads it
/// back into `tmp` and sets `old` again. Each answers 1 at the first call
/// that fails and 0 at the end.
#[rustc_macro_transparency = "semiopaque"]
macro bind_options() {
    #[inline(always)]
    fn bind_to_device<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32>(
        ctx: *const BpfSockAddr<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let veth1: [u8; 16] = *b"test_sock_addr1\0";
        let veth2: [u8; 16] = *b"test_sock_addr2\0";
        let missing: [u8; 16] = *b"nonexistent_dev\0";
        let del_bind = [0_u8; 16];
        let mut veth1_idx = 0_i32;
        let mut veth2_idx = 0_i32;
        if bpf_setsockopt(ctx, 1, 25, veth1.as_ptr(), 16).cast_signed() != 0 {
            return 1;
        }
        if bpf_getsockopt(ctx, 1, 62, (&raw mut veth1_idx).cast(), 4)
            .cast_signed()
            != 0
            || veth1_idx == 0
        {
            return 1;
        }
        if bpf_setsockopt(ctx, 1, 25, veth2.as_ptr(), 16).cast_signed() != 0 {
            return 1;
        }
        if bpf_getsockopt(ctx, 1, 62, (&raw mut veth2_idx).cast(), 4)
            .cast_signed()
            != 0
            || veth2_idx == 0
            || veth1_idx == veth2_idx
        {
            return 1;
        }
        if bpf_setsockopt(ctx, 1, 25, missing.as_ptr(), 16).cast_signed() != -19
        {
            return 1;
        }
        if bpf_setsockopt(ctx, 1, 62, (&raw const veth1_idx).cast(), 4)
            .cast_signed()
            != 0
        {
            return 1;
        }
        if bpf_setsockopt(ctx, 1, 25, del_bind.as_ptr(), 16).cast_signed() != 0
        {
            return 1;
        }
        0
    }

    #[inline(always)]
    fn bind_reuseport<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32>(
        ctx: *const BpfSockAddr<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let mut val: i32 = 1;
        if bpf_setsockopt(ctx, 1, 15, (&raw const val).cast(), 4).cast_signed()
            != 0
        {
            return 1;
        }
        if bpf_getsockopt(ctx, 1, 15, (&raw mut val).cast(), 4).cast_signed()
            != 0
            || val == 0
        {
            return 1;
        }
        val = 0;
        if bpf_setsockopt(ctx, 1, 15, (&raw const val).cast(), 4).cast_signed()
            != 0
        {
            return 1;
        }
        if bpf_getsockopt(ctx, 1, 15, (&raw mut val).cast(), 4).cast_signed()
            != 0
            || val != 0
        {
            return 1;
        }
        0
    }

    #[inline(always)]
    fn misc_opts<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32>(
        ctx: *const BpfSockAddr<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
        opt: i32,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let mut old = 0_i32;
        let mut tmp = 0_i32;
        let new: i32 = 0xeb9f;
        if bpf_getsockopt(
            ctx,
            1,
            i64::from(opt).cast_unsigned(),
            (&raw mut old).cast(),
            4,
        )
        .cast_signed()
            != 0
            || old == new
        {
            return 1;
        }
        if bpf_setsockopt(
            ctx,
            1,
            i64::from(opt).cast_unsigned(),
            (&raw const new).cast(),
            4,
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        if bpf_getsockopt(
            ctx,
            1,
            i64::from(opt).cast_unsigned(),
            (&raw mut tmp).cast(),
            4,
        )
        .cast_signed()
            != 0
            || tmp != new
        {
            return 1;
        }
        if bpf_setsockopt(
            ctx,
            1,
            i64::from(opt).cast_unsigned(),
            (&raw const old).cast(),
            4,
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        0
    }
}

/// `get_set_sk_priority` of `bpf_sockopt_helpers.h:12`, the function the
/// compiler inlines into each program that calls it: reads `SO_PRIORITY`
/// (`SOL_SOCKET` 1, 12) into the 4-byte local `prio` and sets it back,
/// answering 0 at a failed call and 1 otherwise.
#[inline(always)]
fn get_set_sk_priority<
    const PROG_TYPE: u32,
    const EXPECTED_ATTACH_TYPE: u32,
>(
    ctx: *const BpfSockAddr<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
) -> i32 {
    let ctx = ctx.cast::<u8>();
    let mut prio = 0_i32;
    if bpf_getsockopt(ctx, 1, 12, (&raw mut prio).cast(), 4).cast_signed() != 0
    {
        return 0;
    }
    if bpf_setsockopt(ctx, 1, 12, (&raw const prio).cast(), 4).cast_signed()
        != 0
    {
        return 0;
    }
    1
}

/// `progs/bind4_prog.c:99` to `:164`, `bind_v4_prog` and
/// `bind_v4_deny_prog`: the `cgroup/bind4` program returns 0 where
/// `ctx->sk` is null, where `sk->family` (4 of `struct bpf_sock`) differs
/// from `AF_INET` (2), where `ctx->type` (32) is neither `SOCK_STREAM` (1)
/// nor `SOCK_DGRAM` (2), and where `user_ip4` (4) or `user_port` (24)
/// differs from `bpf_htonl(SERV4_IP)` (`0xc0a801fe`) or
/// `bpf_htons(SERV4_PORT)` (4040); it rebuilds `user_ip4` from its four
/// 1-byte loads (`load_byte` of `bind_prog.h`, each shifted by `8 * b`) and
/// `user_port` from its two, and `user_ip4` again from its two 2-byte loads
/// (`load_word`, shifted by `16 * w`), returning 0 at a mismatch; it returns 0
/// where `bind_to_device`, `misc_opts(ctx, SO_MARK)` (36), `misc_opts(ctx,
/// SO_PRIORITY)` (12) or `bind_reuseport` answers nonzero, and otherwise
/// stores `bpf_htonl(SERV4_REWRITE_IP)` (`0x7f000001`) and
/// `bpf_htons(SERV4_REWRITE_PORT)` (4444) and returns 1. The deny program
/// returns 0. A `bind4` exit lies in `[0, 3]`. `prog_tests/sock_addr.c`
/// loads each through `BPF_SKEL_FUNCS` with `expected_attach_type`
/// `BPF_CGROUP_INET4_BIND` and ends the run of the row where `bind4_prog__load`
/// fails (`ASSERT_TRUE(expect_reject, "unexpected rejection")`), and
/// `prog_tests/bind_perm.c` and `prog_tests/sock_addr.c` (the
/// `BPF_SKEL_FUNCS_RAW` loads) load the object the same way: the kernel
/// loads both programs.
const _: () = {
    bind_options!();

    #[inline(never)]
    fn bind_v4_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_BIND,
        >,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            64,
        ))
        .cast::<u8>();
        let ctx = ptr::from_mut(context).cast::<u8>();
        let r0: u64 = 'exit: {
            if sk.is_null() {
                break 'exit 0;
            }
            if load32(sk, 4) != 2 {
                break 'exit 0;
            }
            let ty = load32(ctx, 32);
            if ty != 1 && ty != 2 {
                break 'exit 0;
            }
            if load32(ctx, 4) != u64::from(0xc0a801fe_u32.to_be())
                || load32(ctx, 24) != u64::from(4040_u16.to_be())
            {
                break 'exit 0;
            }
            let mut user_ip4: u64 = 0;
            user_ip4 |= load8(ctx, 4);
            user_ip4 |= load8(ctx, 5) << 8;
            user_ip4 |= load8(ctx, 6) << 16;
            user_ip4 |= load8(ctx, 7) << 24;
            if load32(ctx, 4) != user_ip4 {
                break 'exit 0;
            }
            let mut user_port: u64 = 0;
            user_port |= load8(ctx, 24);
            user_port |= load8(ctx, 25) << 8;
            if load32(ctx, 24) != user_port & 0xffff {
                break 'exit 0;
            }
            user_ip4 = 0;
            user_ip4 |= load16(ctx, 4);
            user_ip4 |= load16(ctx, 6) << 16;
            if load32(ctx, 4) != user_ip4 {
                break 'exit 0;
            }
            if bind_to_device(ptr::from_ref(context)) != 0 {
                break 'exit 0;
            }
            if misc_opts(ptr::from_ref(context), 36) != 0
                || misc_opts(ptr::from_ref(context), 12) != 0
            {
                break 'exit 0;
            }
            if bind_reuseport(ptr::from_ref(context)) != 0 {
                break 'exit 0;
            }
            store32(ctx, 4, u64::from(0x7f000001_u32.to_be()));
            store32(ctx, 24, u64::from(4444_u16.to_be()));
            1
        };
        bounded(r0, 0, 3)
    }

    #[inline(never)]
    fn bind_v4_deny_prog(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_BIND,
        >,
    ) -> u64 {
        bounded(0, 0, 3)
    }

    holds!(bind_v4_deny_prog => [LinuxSafe, XDP]);
    pending!(bind_v4_prog => [LinuxSafe, XDP]);
};

/// `progs/bind4_prog.c:99`, `bind_v4_prog` as "bind4: load prog with wrong
/// expected attach type" of `prog_tests/sock_addr.c:554` loads it, with
/// `expected_attach_type` `BPF_CGROUP_INET6_BIND`: `sock_addr_is_valid_access`
/// admits `user_ip4` for the `INET4` attach types alone, so the load of
/// `ctx->user_ip4` past the checks of `sk`, `family` and `type` reads as
/// [`ended`] (`invalid bpf_context access`). `.expected_result =
/// LOAD_REJECT` (`ASSERT_FALSE(expect_reject, "expected rejection")` past a
/// load that succeeds): the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn bind_v4_prog(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_BIND,
        >,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            64,
        ))
        .cast::<u8>();
        let ctx = ptr::from_ref(context).cast::<u8>();
        if sk.is_null() {
            return bounded(0, 0, 3);
        }
        if load32(sk, 4) != 2 {
            return bounded(0, 0, 3);
        }
        let ty = load32(ctx, 32);
        if ty != 1 && ty != 2 {
            return bounded(0, 0, 3);
        }
        ended()
    }

    breaks!(bind_v4_prog => [LinuxSafe, XDP]);
};

/// `progs/bind6_prog.c:112` to `:181`, `bind_v6_prog` and
/// `bind_v6_deny_prog`: the `cgroup/bind6` program returns 0 where
/// `ctx->sk` is null, where `sk->family` differs from `AF_INET6` (10), where
/// `ctx->type` is neither `SOCK_STREAM` nor `SOCK_DGRAM`, and where
/// `user_ip6[0]` to `user_ip6[3]` (8 to 20) or `user_port` differ from
/// `bpf_htonl` of `0xfaceb00c`, `0x12345678`, `0x00000000`, `0x0000abcd` or
/// `bpf_htons(SERV6_PORT)` (6060); for `i` from 0 to 3 it rebuilds
/// `user_ip6[i]` from its four 1-byte loads, then `user_port` from its two,
/// then for `i` from 0 to 3 `user_ip6[i]` from its two 2-byte loads,
/// returning 0 at a mismatch; it returns 0 where `bind_to_device`,
/// `misc_opts(ctx, SO_MARK)`, `misc_opts(ctx, SO_PRIORITY)` or
/// `bind_reuseport` answers nonzero, and otherwise stores `bpf_htonl` of 0,
/// 0, 0 and 1 into `user_ip6[0]` to `user_ip6[3]` and `bpf_htons(6666)` into
/// `user_port` and returns 1. The deny program returns 0.
/// `prog_tests/sock_addr.c` and `prog_tests/bind_perm.c` load the object
/// with `expected_attach_type` `BPF_CGROUP_INET6_BIND`: the kernel loads
/// both programs.
const _: () = {
    bind_options!();

    #[inline(never)]
    fn bind_v6_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_BIND,
        >,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            64,
        ))
        .cast::<u8>();
        let ctx = ptr::from_mut(context).cast::<u8>();
        let r0: u64 = 'exit: {
            if sk.is_null() {
                break 'exit 0;
            }
            if load32(sk, 4) != 10 {
                break 'exit 0;
            }
            let ty = load32(ctx, 32);
            if ty != 1 && ty != 2 {
                break 'exit 0;
            }
            if load32(ctx, 8) != u64::from(0xfaceb00c_u32.to_be())
                || load32(ctx, 12) != u64::from(0x12345678_u32.to_be())
                || load32(ctx, 16) != u64::from(0x00000000_u32.to_be())
                || load32(ctx, 20) != u64::from(0x0000abcd_u32.to_be())
                || load32(ctx, 24) != u64::from(6060_u16.to_be())
            {
                break 'exit 0;
            }
            for i in 0..4_isize {
                let field = 8 + 4 * i;
                let mut user_ip6: u64 = 0;
                user_ip6 |= load8(ctx, field);
                user_ip6 |= load8(ctx, field + 1) << 8;
                user_ip6 |= load8(ctx, field + 2) << 16;
                user_ip6 |= load8(ctx, field + 3) << 24;
                if load32(ctx, field) != user_ip6 {
                    break 'exit 0;
                }
            }
            let mut user_port: u64 = 0;
            user_port |= load8(ctx, 24);
            user_port |= load8(ctx, 25) << 8;
            if load32(ctx, 24) != user_port & 0xffff {
                break 'exit 0;
            }
            for i in 0..4_isize {
                let field = 8 + 4 * i;
                let mut user_ip6: u64 = 0;
                user_ip6 |= load16(ctx, field);
                user_ip6 |= load16(ctx, field + 2) << 16;
                if load32(ctx, field) != user_ip6 {
                    break 'exit 0;
                }
            }
            if bind_to_device(ptr::from_ref(context)) != 0 {
                break 'exit 0;
            }
            if misc_opts(ptr::from_ref(context), 36) != 0
                || misc_opts(ptr::from_ref(context), 12) != 0
            {
                break 'exit 0;
            }
            if bind_reuseport(ptr::from_ref(context)) != 0 {
                break 'exit 0;
            }
            store32(ctx, 8, u64::from(0x00000000_u32.to_be()));
            store32(ctx, 12, u64::from(0x00000000_u32.to_be()));
            store32(ctx, 16, u64::from(0x00000000_u32.to_be()));
            store32(ctx, 20, u64::from(0x00000001_u32.to_be()));
            store32(ctx, 24, u64::from(6666_u16.to_be()));
            1
        };
        bounded(r0, 0, 3)
    }

    #[inline(never)]
    fn bind_v6_deny_prog(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_BIND,
        >,
    ) -> u64 {
        bounded(0, 0, 3)
    }

    holds!(bind_v6_deny_prog => [LinuxSafe, XDP]);
    pending!(bind_v6_prog => [LinuxSafe, XDP]);
};

/// `progs/bind6_prog.c:112`, `bind_v6_prog` as "bind6: load prog with wrong
/// expected attach type" of `prog_tests/sock_addr.c:650` loads it, with
/// `expected_attach_type` `BPF_CGROUP_INET4_BIND`: the load of
/// `ctx->user_ip6[0]` past the checks of `sk`, `family` and `type` reads as
/// [`ended`] (`invalid bpf_context access`, `user_ip6` belonging to the
/// `INET6` attach types). `.expected_result = LOAD_REJECT`: the kernel ends
/// the load.
const _: () = {
    #[inline(never)]
    fn bind_v6_prog(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_BIND,
        >,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            64,
        ))
        .cast::<u8>();
        let ctx = ptr::from_ref(context).cast::<u8>();
        if sk.is_null() {
            return bounded(0, 0, 3);
        }
        if load32(sk, 4) != 10 {
            return bounded(0, 0, 3);
        }
        let ty = load32(ctx, 32);
        if ty != 1 && ty != 2 {
            return bounded(0, 0, 3);
        }
        ended()
    }

    breaks!(bind_v6_prog => [LinuxSafe, XDP]);
};

/// `progs/bind_perm.c:13` to `:44`, `bind_v4_prog` and `bind_v6_prog`: the
/// `cgroup/bind4` and `cgroup/bind6` programs return `bind_prog(ctx,
/// AF_INET)` and `bind_prog(ctx, AF_INET6)`, the `__always_inline` function
/// that returns 0 where `ctx->sk` is null, where `sk->family` differs from
/// `family` or where `ctx->type` differs from `SOCK_STREAM`, `1 | 2` where
/// `ctx->user_port` equals `bpf_htons(111)`, and 1 otherwise.
/// `prog_tests/bind_perm.c` states `ASSERT_OK_PTR(skel, "skel")` on
/// `bind_perm__open_and_load()`: the kernel loads both programs.
const _: () = {
    #[inline(always)]
    fn bind_prog<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32>(
        context: &BpfSockAddr<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
        family: u64,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            64,
        ))
        .cast::<u8>();
        let ctx = ptr::from_ref(context).cast::<u8>();
        if sk.is_null() {
            return 0;
        }
        if load32(sk, 4) != family {
            return 0;
        }
        if load32(ctx, 32) != 1 {
            return 0;
        }
        if load32(ctx, 24) == u64::from(111_u16.to_be()) {
            return 1 | 2;
        }
        1
    }

    #[inline(never)]
    fn bind_v4_prog(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_BIND,
        >,
    ) -> u64 {
        bounded(bind_prog(context, 2), 0, 3)
    }

    #[inline(never)]
    fn bind_v6_prog(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_BIND,
        >,
    ) -> u64 {
        bounded(bind_prog(context, 10), 0, 3)
    }

    pending!(bind_v4_prog, bind_v6_prog => [LinuxSafe, XDP]);
};

/// The static helpers of `progs/connect4_prog.c:36` to `:122`, spelled once
/// for the two loads of `connect_v4_prog`: `verify_cc` reads
/// `TCP_CONGESTION` (`SOL_TCP` 6, 13) into the 16-byte local `buf`
/// (`TCP_CA_NAME_MAX`) and compares it with `expected` through
/// `bpf_strncmp(buf, TCP_CA_NAME_MAX, expected)`; `set_cc` sets the
/// `.rodata` names `reno` and `cubic` (5 and 6 bytes) and checks each;
/// `bind_to_device` sets `SO_BINDTODEVICE` to `"test_sock_addr1"`,
/// `"test_sock_addr2"`, `"nonexistent_dev"` (expecting `-ENODEV`) and the
/// empty name; `set_keepalive` sets `SO_KEEPALIVE` (9) to 1, and for a
/// `SOCK_STREAM` socket `TCP_KEEPIDLE` (4), `TCP_KEEPINTVL` (5),
/// `TCP_KEEPCNT` (6), `TCP_SYNCNT` (7) and `TCP_USER_TIMEOUT` (18) to 1,
/// then `SO_KEEPALIVE` to 0; `set_notsent_lowat` sets `TCP_NOTSENT_LOWAT`
/// (25) to 65535 for a `SOCK_STREAM` socket. Each answers 1 at the first
/// call that fails and 0 at the end.
#[rustc_macro_transparency = "semiopaque"]
macro connect4_options() {
    #[inline(always)]
    fn verify_cc(
        ctx: *const BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
        expected: *const u8,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let mut buf = [0_u8; 16];
        if bpf_getsockopt(ctx, 6, 13, buf.as_mut_ptr(), 16).cast_signed() != 0 {
            return 1;
        }
        if bpf_strncmp(buf.as_ptr(), 16, expected).cast_signed() != 0 {
            return 1;
        }
        0
    }

    #[inline(always)]
    fn set_cc(
        ctx: *const BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
        reno: &[u8; 5],
        cubic: &[u8; 6],
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        if bpf_setsockopt(ctx, 6, 13, reno.as_ptr(), 5).cast_signed() != 0 {
            return 1;
        }
        if verify_cc(ctx.cast(), reno.as_ptr()) != 0 {
            return 1;
        }
        if bpf_setsockopt(ctx, 6, 13, cubic.as_ptr(), 6).cast_signed() != 0 {
            return 1;
        }
        if verify_cc(ctx.cast(), cubic.as_ptr()) != 0 {
            return 1;
        }
        0
    }

    #[inline(always)]
    fn bind_to_device(
        ctx: *const BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let veth1: [u8; 16] = *b"test_sock_addr1\0";
        let veth2: [u8; 16] = *b"test_sock_addr2\0";
        let missing: [u8; 16] = *b"nonexistent_dev\0";
        let del_bind = [0_u8; 16];
        if bpf_setsockopt(ctx, 1, 25, veth1.as_ptr(), 16).cast_signed() != 0 {
            return 1;
        }
        if bpf_setsockopt(ctx, 1, 25, veth2.as_ptr(), 16).cast_signed() != 0 {
            return 1;
        }
        if bpf_setsockopt(ctx, 1, 25, missing.as_ptr(), 16).cast_signed() != -19
        {
            return 1;
        }
        if bpf_setsockopt(ctx, 1, 25, del_bind.as_ptr(), 16).cast_signed() != 0
        {
            return 1;
        }
        0
    }

    #[inline(always)]
    fn set_keepalive(
        ctx: *const BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let zero = 0_i32;
        let one = 1_i32;
        let one_ptr = (&raw const one).cast();
        if bpf_setsockopt(ctx, 1, 9, one_ptr, 4).cast_signed() != 0 {
            return 1;
        }
        if load32(ctx, 32) == 1 {
            if bpf_setsockopt(ctx, 6, 4, one_ptr, 4).cast_signed() != 0 {
                return 1;
            }
            if bpf_setsockopt(ctx, 6, 5, one_ptr, 4).cast_signed() != 0 {
                return 1;
            }
            if bpf_setsockopt(ctx, 6, 6, one_ptr, 4).cast_signed() != 0 {
                return 1;
            }
            if bpf_setsockopt(ctx, 6, 7, one_ptr, 4).cast_signed() != 0 {
                return 1;
            }
            if bpf_setsockopt(ctx, 6, 18, one_ptr, 4).cast_signed() != 0 {
                return 1;
            }
        }
        if bpf_setsockopt(ctx, 1, 9, (&raw const zero).cast(), 4).cast_signed()
            != 0
        {
            return 1;
        }
        0
    }

    #[inline(always)]
    fn set_notsent_lowat(
        ctx: *const BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let lowat = 65535_i32;
        if load32(ctx, 32) == 1
            && bpf_setsockopt(ctx, 6, 25, (&raw const lowat).cast(), 4)
                .cast_signed()
                != 0
        {
            return 1;
        }
        0
    }

    #[inline(always)]
    fn lookup(
        ctx: *const BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
        tuple: &[u8; 36],
        ty: u64,
    ) -> *const u8 {
        let ctx = ctx.cast::<u8>();
        if ty == 1 {
            bpf_sk_lookup_tcp(
                ctx,
                tuple.as_ptr(),
                12,
                (-1_i64).cast_unsigned(),
                0,
            )
            .cast()
        } else {
            bpf_sk_lookup_udp(
                ctx,
                tuple.as_ptr(),
                12,
                (-1_i64).cast_unsigned(),
                0,
            )
            .cast()
        }
    }
}

/// `progs/connect4_prog.c:34` and `:124` to `:197`, `connect_v4_prog`,
/// `connect_v4_deny_prog` and the global `do_bind`: the `cgroup/connect4`
/// program fills the 36-byte `struct bpf_sock_tuple tuple = {}` with the
/// zero `saddr` (0) and `sport` (8), `daddr` (4) `bpf_htonl(0x7f000001U)`
/// and `dport` (10) `bpf_htons(4444)`; returns 0 where `bind_to_device`,
/// `set_keepalive` or `set_notsent_lowat` answers nonzero or where
/// `ctx->type` is neither `SOCK_STREAM` nor `SOCK_DGRAM`; looks the tuple up
/// through `bpf_sk_lookup_tcp` for a stream and `bpf_sk_lookup_udp`
/// otherwise (`sizeof(tuple.ipv4)` 12, `BPF_F_CURRENT_NETNS` -1, flags 0),
/// returns 0 for null, releases the socket and returns 0 where its
/// `src_ip4` (24) differs from `daddr` or its `src_port` (44) from 4444, and
/// releases it otherwise; returns 0 where a stream fails `set_cc`; stores
/// `bpf_htonl(0x7f000001U)` into `user_ip4` and `bpf_htons(4444)` into
/// `user_port`, and returns 1 where `do_bind(ctx)` answers nonzero, 0
/// otherwise. The `__weak` `do_bind` hands `bpf_bind` the 16-byte `struct
/// sockaddr_in sa = {}` with `sin_family` `AF_INET`, `sin_port`
/// `bpf_htons(0)` and `sin_addr` `bpf_htonl(0x7f000004U)`, answering 0 where
/// the bind fails and 1 otherwise. The deny program returns 0. A `connect4`
/// exit lies in `[0, 1]`. `prog_tests/sock_addr.c` loads the object with
/// `expected_attach_type` `BPF_CGROUP_INET4_CONNECT`, and
/// `prog_tests/fexit_bpf2bpf.c` (`bpf_object__load` of the target of
/// `freplace_connect4.bpf.o`) loads it too: the kernel loads both programs.
const _: () = {
    connect4_options!();

    #[inline(never)]
    fn do_bind(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
    ) -> i32 {
        global();
        let mut sa = [0_u8; 16];
        let pointer = sa.as_mut_ptr();
        store16(pointer, 0, 2);
        store16(pointer, 2, u64::from(0_u16.to_be()));
        store32(pointer, 4, u64::from(0x7f000004_u32.to_be()));
        if bpf_bind(ptr::from_ref(context).cast::<u8>(), sa.as_ptr(), 16)
            .cast_signed()
            != 0
        {
            return 0;
        }
        1
    }

    #[inline(never)]
    fn connect_v4_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
        reno: &[u8; 5],
        cubic: &[u8; 6],
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        let r0: u64 = 'exit: {
            let mut tuple = [0_u8; 36];
            let t = tuple.as_mut_ptr();
            store32(t, 0, 0);
            store16(t, 8, 0);
            store32(t, 4, u64::from(0x7f000001_u32.to_be()));
            store16(t, 10, u64::from(4444_u16.to_be()));
            if bind_to_device(ptr::from_ref(context)) != 0 {
                break 'exit 0;
            }
            if set_keepalive(ctx.cast()) != 0 {
                break 'exit 0;
            }
            if set_notsent_lowat(ctx.cast()) != 0 {
                break 'exit 0;
            }
            let ty = load32(ctx, 32);
            if ty != 1 && ty != 2 {
                break 'exit 0;
            }
            let sk = lookup(ctx.cast(), &tuple, ty);
            if sk.is_null() {
                break 'exit 0;
            }
            if load32(sk, 24) != load32(tuple.as_ptr(), 4)
                || load32(sk, 44) != 4444
            {
                bpf_sk_release(sk.cast());
                break 'exit 0;
            }
            bpf_sk_release(sk.cast());
            if load32(ctx, 32) == 1 && set_cc(ctx.cast(), reno, cubic) != 0 {
                break 'exit 0;
            }
            store32(ctx, 4, u64::from(0x7f000001_u32.to_be()));
            store32(ctx, 24, u64::from(4444_u16.to_be()));
            if do_bind(context) != 0 { 1 } else { 0 }
        };
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn connect_v4_deny_prog(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
    ) -> u64 {
        bounded(0, 0, 1)
    }

    holds!(connect_v4_deny_prog => [LinuxSafe, XDP]);
    pending!(connect_v4_prog => [LinuxSafe, XDP]);
};

/// `progs/connect4_prog.c:124`, `connect_v4_prog` as "connect4: load prog
/// with wrong expected attach type" of `prog_tests/sock_addr.c:878` loads
/// it, with `expected_attach_type` `BPF_CGROUP_INET6_CONNECT`: every
/// instruction up to the release of the looked-up socket and `set_cc` passes,
/// and the store into `ctx->user_ip4` reads as [`ended`] (`invalid
/// bpf_context access`). `.expected_result = LOAD_REJECT`: the kernel ends
/// the load.
const _: () = {
    connect4_options!();

    #[inline(never)]
    fn connect_v4_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
        reno: &[u8; 5],
        cubic: &[u8; 6],
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        let r0: u64 = 'exit: {
            let mut tuple = [0_u8; 36];
            let t = tuple.as_mut_ptr();
            store32(t, 0, 0);
            store16(t, 8, 0);
            store32(t, 4, u64::from(0x7f000001_u32.to_be()));
            store16(t, 10, u64::from(4444_u16.to_be()));
            if bind_to_device(ptr::from_ref(context)) != 0 {
                break 'exit 0;
            }
            if set_keepalive(ctx.cast()) != 0 {
                break 'exit 0;
            }
            if set_notsent_lowat(ctx.cast()) != 0 {
                break 'exit 0;
            }
            let ty = load32(ctx, 32);
            if ty != 1 && ty != 2 {
                break 'exit 0;
            }
            let sk = lookup(ctx.cast(), &tuple, ty);
            if sk.is_null() {
                break 'exit 0;
            }
            if load32(sk, 24) != load32(tuple.as_ptr(), 4)
                || load32(sk, 44) != 4444
            {
                bpf_sk_release(sk.cast());
                break 'exit 0;
            }
            bpf_sk_release(sk.cast());
            if load32(ctx, 32) == 1 && set_cc(ctx.cast(), reno, cubic) != 0 {
                break 'exit 0;
            }
            ended()
        };
        bounded(r0, 0, 1)
    }

    breaks!(connect_v4_prog => [LinuxSafe, XDP]);
};

/// `progs/connect6_prog.c:28` to `:92`, `connect_v6_prog` and
/// `connect_v6_deny_prog`: the `cgroup/connect6` program fills the 36-byte
/// tuple with the zero `saddr` (0 to 16) and `sport` (32), `daddr[0]` to
/// `daddr[3]` (16 to 28) `bpf_htonl` of 0, 0, 0 and 1 and `dport` (34)
/// `bpf_htons(6666)`; returns 0 where `ctx->type` is neither `SOCK_STREAM`
/// nor `SOCK_DGRAM`; looks the tuple up through `bpf_sk_lookup_tcp` or
/// `bpf_sk_lookup_udp` (`sizeof(tuple.ipv6)` 36, `BPF_F_CURRENT_NETNS`),
/// returns 0 for null, releases the socket and returns 0 where its
/// `src_ip6[0]` to `src_ip6[3]` (28 to 40) differ from `daddr` or its
/// `src_port` from 6666, and releases it otherwise; stores `bpf_htonl` of 0,
/// 0, 0 and 1 into `user_ip6[0]` to `user_ip6[3]` and `bpf_htons(6666)` into
/// `user_port`; zeroes the 28-byte `struct sockaddr_in6 sa`, sets
/// `sin6_family` (0) to `AF_INET6`, `sin6_port` (2) to `bpf_htons(0)` and
/// `s6_addr32[0]` to `s6_addr32[3]` (8 to 20) to `bpf_htonl` of 0, 0, 0 and
/// 6, and returns 0 where `bpf_bind(ctx, &sa, sizeof(sa))` fails and 1
/// otherwise. The deny program returns 0. `prog_tests/sock_addr.c` loads
/// the object with `expected_attach_type` `BPF_CGROUP_INET6_CONNECT`: the
/// kernel loads both programs.
const _: () = {
    #[inline(always)]
    fn lookup(
        ctx: *const BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_CONNECT,
        >,
        tuple: &[u8; 36],
        ty: u64,
    ) -> *const u8 {
        let ctx = ctx.cast::<u8>();
        if ty == 1 {
            bpf_sk_lookup_tcp(
                ctx,
                tuple.as_ptr(),
                36,
                (-1_i64).cast_unsigned(),
                0,
            )
            .cast()
        } else {
            bpf_sk_lookup_udp(
                ctx,
                tuple.as_ptr(),
                36,
                (-1_i64).cast_unsigned(),
                0,
            )
            .cast()
        }
    }

    #[inline(never)]
    fn connect_v6_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_CONNECT,
        >,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        let r0: u64 = 'exit: {
            let mut tuple = [0_u8; 36];
            let t = tuple.as_mut_ptr();
            store64(t, 0, 0);
            store64(t, 8, 0);
            store16(t, 32, 0);
            store32(t, 16, u64::from(0_u32.to_be()));
            store32(t, 20, u64::from(0_u32.to_be()));
            store32(t, 24, u64::from(0_u32.to_be()));
            store32(t, 28, u64::from(1_u32.to_be()));
            store16(t, 34, u64::from(6666_u16.to_be()));
            let ty = load32(ctx, 32);
            if ty != 1 && ty != 2 {
                break 'exit 0;
            }
            let sk = lookup(ctx.cast(), &tuple, ty);
            if sk.is_null() {
                break 'exit 0;
            }
            let daddr = tuple.as_ptr();
            if load32(sk, 28) != load32(daddr, 16)
                || load32(sk, 32) != load32(daddr, 20)
                || load32(sk, 36) != load32(daddr, 24)
                || load32(sk, 40) != load32(daddr, 28)
                || load32(sk, 44) != 6666
            {
                bpf_sk_release(sk.cast());
                break 'exit 0;
            }
            bpf_sk_release(sk.cast());
            store32(ctx, 8, u64::from(0_u32.to_be()));
            store32(ctx, 12, u64::from(0_u32.to_be()));
            store32(ctx, 16, u64::from(0_u32.to_be()));
            store32(ctx, 20, u64::from(1_u32.to_be()));
            store32(ctx, 24, u64::from(6666_u16.to_be()));
            let mut sa = [0_u8; 28];
            let pointer = sa.as_mut_ptr();
            store16(pointer, 0, 10);
            store16(pointer, 2, u64::from(0_u16.to_be()));
            store32(pointer, 8, u64::from(0_u32.to_be()));
            store32(pointer, 12, u64::from(0_u32.to_be()));
            store32(pointer, 16, u64::from(0_u32.to_be()));
            store32(pointer, 20, u64::from(6_u32.to_be()));
            if bpf_bind(ctx, sa.as_ptr(), 28).cast_signed() != 0 {
                break 'exit 0;
            }
            1
        };
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn connect_v6_deny_prog(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_CONNECT,
        >,
    ) -> u64 {
        bounded(0, 0, 1)
    }

    holds!(connect_v6_deny_prog => [LinuxSafe, XDP]);
    pending!(connect_v6_prog => [LinuxSafe, XDP]);
};

/// `progs/connect6_prog.c:28`, `connect_v6_prog` as "connect6: load prog
/// with wrong expected attach type" of `prog_tests/sock_addr.c:974` loads
/// it, with `expected_attach_type` `BPF_CGROUP_INET4_CONNECT`: the lookup
/// and the release pass, and the store into `ctx->user_ip6[0]` reads as
/// [`ended`] (`invalid bpf_context access`). `.expected_result =
/// LOAD_REJECT`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn connect_v6_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_CONNECT,
        >,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        let r0: u64 = 'exit: {
            let mut tuple = [0_u8; 36];
            let t = tuple.as_mut_ptr();
            store64(t, 0, 0);
            store64(t, 8, 0);
            store16(t, 32, 0);
            store32(t, 16, u64::from(0_u32.to_be()));
            store32(t, 20, u64::from(0_u32.to_be()));
            store32(t, 24, u64::from(0_u32.to_be()));
            store32(t, 28, u64::from(1_u32.to_be()));
            store16(t, 34, u64::from(6666_u16.to_be()));
            let ty = load32(ctx, 32);
            if ty != 1 && ty != 2 {
                break 'exit 0;
            }
            let sk = if ty == 1 {
                bpf_sk_lookup_tcp(
                    ctx,
                    tuple.as_ptr(),
                    36,
                    (-1_i64).cast_unsigned(),
                    0,
                )
            } else {
                bpf_sk_lookup_udp(
                    ctx,
                    tuple.as_ptr(),
                    36,
                    (-1_i64).cast_unsigned(),
                    0,
                )
            };
            if sk.is_null() {
                break 'exit 0;
            }
            let daddr = tuple.as_ptr();
            if load32(sk.cast(), 28) != load32(daddr, 16)
                || load32(sk.cast(), 32) != load32(daddr, 20)
                || load32(sk.cast(), 36) != load32(daddr, 24)
                || load32(sk.cast(), 40) != load32(daddr, 28)
                || load32(sk.cast(), 44) != 6666
            {
                bpf_sk_release(sk.cast());
                break 'exit 0;
            }
            bpf_sk_release(sk.cast());
            ended()
        };
        bounded(r0, 0, 1)
    }

    breaks!(connect_v6_prog => [LinuxSafe, XDP]);
};

/// `progs/connect4_dropper.c:17`, `connect_v4_dropper`: the
/// `cgroup/connect4` program returns `VERDICT_PROCEED` (1) where
/// `ctx->type` differs from `SOCK_STREAM`, `VERDICT_REJECT` (0) where
/// `ctx->user_port` equals `bpf_htons(port)` of the `.bss` global `int
/// port`, and `VERDICT_PROCEED` otherwise. `prog_tests/cgroup_v1v2.c` states
/// `ASSERT_OK_PTR(skel, "connect4_dropper__open_and_load")`: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    fn connect_v4_dropper(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
        port: &i32,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        let r0: u64 = if load32(ctx, 32) != 1 {
            1
        } else if load32(ctx, 24)
            == u64::from(low16(u64::from(port.cast_unsigned())).swap_bytes())
        {
            0
        } else {
            1
        };
        bounded(r0, 0, 1)
    }

    holds!(connect_v4_dropper => [LinuxSafe, XDP]);
};

/// `progs/connect_force_port4.c:30` to `:89`, `connect4`, `getsockname4` and
/// `getpeername4`, over the `.bss` global `__u16 port` the loader sets and
/// the `BPF_MAP_TYPE_SK_STORAGE` map `service_mapping` of the 8-byte `struct
/// svc_addr` (`addr` 0, `port` 4): `connect4` hands `bpf_bind` the 16-byte
/// `sa = {}` with `sin_family` `AF_INET`, `sin_port` `bpf_htons(22222)` and
/// `sin_addr` `bpf_htonl(0x7f000001)`, returning 0 where the bind fails; where
/// `ctx->user_port` equals `bpf_htons(60000)` it takes `orig =
/// bpf_sk_storage_get(&service_mapping, ctx->sk, 0,
/// BPF_SK_STORAGE_GET_F_CREATE)` (1), returns 0 for null, stores
/// `ctx->user_ip4` and `ctx->user_port` into `orig->addr` and `orig->port`
/// and `bpf_htonl(0x7f000001)` and `bpf_htons(port)` into `user_ip4` and
/// `user_port`; it returns 1. `getsockname4` returns 1 where
/// `get_set_sk_priority` answers 0, stores `bpf_htonl(0x01020304)` and
/// `bpf_htons(60000)` where `user_port` equals `bpf_htons(port)`, and
/// returns 1; `getpeername4` returns 1 where `get_set_sk_priority` answers
/// 0, and where `user_port` equals `bpf_htons(port)` takes the storage
/// without the create flag and, where it answers non-null, stores its `addr`
/// and `port` into `user_ip4` and `user_port`, returning 1.
/// `prog_tests/connect_force_port.c` states `ASSERT_OK(err,
/// "bpf_obj_load")` on `bpf_object__load(obj)`: the kernel loads the three
/// programs.
const _: () = {
    static SERVICE_MAPPING: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn connect4(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
        port: &u16,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            64,
        ))
        .cast::<u8>();
        let service_mapping = &raw const SERVICE_MAPPING;
        let ctx = ptr::from_mut(context).cast::<u8>();
        let r0: u64 = 'exit: {
            let mut sa = [0_u8; 16];
            let pointer = sa.as_mut_ptr();
            store16(pointer, 0, 2);
            store16(pointer, 2, u64::from(22222_u16.to_be()));
            store32(pointer, 4, u64::from(0x7f000001_u32.to_be()));
            if bpf_bind(ctx, sa.as_ptr(), 16).cast_signed() != 0 {
                break 'exit 0;
            }
            if load32(ctx, 24) == u64::from(60000_u16.to_be()) {
                let orig = bpf_sk_storage_get(
                    service_mapping,
                    sk.cast(),
                    ptr::null_mut(),
                    1,
                );
                if orig.is_null() {
                    break 'exit 0;
                }
                store32(orig, 0, load32(ctx, 4));
                store16(orig, 4, load32(ctx, 24));
                store32(ctx, 4, u64::from(0x7f000001_u32.to_be()));
                store32(ctx, 24, u64::from(port.swap_bytes()));
            }
            1
        };
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn getsockname4(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_GETSOCKNAME,
        >,
        port: &u16,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        if get_set_sk_priority(ptr::from_ref(context)) == 0 {
            return bounded(1, 1, 1);
        }
        if load32(ctx, 24) == u64::from(port.swap_bytes()) {
            store32(ctx, 4, u64::from(0x01020304_u32.to_be()));
            store32(ctx, 24, u64::from(60000_u16.to_be()));
        }
        bounded(1, 1, 1)
    }

    #[inline(never)]
    fn getpeername4(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_GETPEERNAME,
        >,
        port: &u16,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            64,
        ))
        .cast::<u8>();
        let service_mapping = &raw const SERVICE_MAPPING;
        let ctx = ptr::from_mut(context).cast::<u8>();
        if get_set_sk_priority(ptr::from_ref(context)) == 0 {
            return bounded(1, 1, 1);
        }
        if load32(ctx, 24) == u64::from(port.swap_bytes()) {
            let orig = bpf_sk_storage_get(
                service_mapping,
                sk.cast(),
                ptr::null_mut(),
                0,
            );
            if !orig.is_null() {
                store32(ctx, 4, load32(orig, 0));
                store32(ctx, 24, load16(orig, 4));
            }
        }
        bounded(1, 1, 1)
    }

    pending!(connect4, getsockname4, getpeername4 => [LinuxSafe, XDP]);
};

/// `progs/connect_force_port6.c:30` to `:100`, `connect6`, `getsockname6` and
/// `getpeername6`, over `port` and the `service_mapping` storage of the
/// 20-byte `struct svc_addr` (`addr[4]` 0 to 12, `port` 16): `connect6` hands
/// `bpf_bind` the 28-byte `sa = {}` with `sin6_family` `AF_INET6`,
/// `sin6_port` `bpf_htons(22223)` and `s6_addr32[3]` (20) `bpf_htonl(1)`,
/// returning 0 where the bind fails; where `user_port` equals
/// `bpf_htons(60000)` it takes the storage with
/// `BPF_SK_STORAGE_GET_F_CREATE`, returns 0 for null, stores `user_ip6[0]`
/// to `user_ip6[3]` and `user_port` into `orig`, and 0, 0, 0,
/// `bpf_htonl(1)` and `bpf_htons(port)` into `user_ip6` and `user_port`; it
/// returns 1. `getsockname6` stores `bpf_htonl(0xfc000000)`, 0, 0,
/// `bpf_htonl(1)` and `bpf_htons(60000)` where `user_port` equals
/// `bpf_htons(port)`; `getpeername6` stores the `addr` and `port` of the
/// storage there; both return 1, and 1 where `get_set_sk_priority` answers
/// 0. `prog_tests/connect_force_port.c` states `ASSERT_OK(err,
/// "bpf_obj_load")`: the kernel loads the three programs.
const _: () = {
    static SERVICE_MAPPING: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 20, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn connect6(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_CONNECT,
        >,
        port: &u16,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            64,
        ))
        .cast::<u8>();
        let service_mapping = &raw const SERVICE_MAPPING;
        let ctx = ptr::from_mut(context).cast::<u8>();
        let r0: u64 = 'exit: {
            let mut sa = [0_u8; 28];
            let pointer = sa.as_mut_ptr();
            store16(pointer, 0, 10);
            store16(pointer, 2, u64::from(22223_u16.to_be()));
            store32(pointer, 20, u64::from(1_u32.to_be()));
            if bpf_bind(ctx, sa.as_ptr(), 28).cast_signed() != 0 {
                break 'exit 0;
            }
            if load32(ctx, 24) == u64::from(60000_u16.to_be()) {
                let orig = bpf_sk_storage_get(
                    service_mapping,
                    sk.cast(),
                    ptr::null_mut(),
                    1,
                );
                if orig.is_null() {
                    break 'exit 0;
                }
                store32(orig, 0, load32(ctx, 8));
                store32(orig, 4, load32(ctx, 12));
                store32(orig, 8, load32(ctx, 16));
                store32(orig, 12, load32(ctx, 20));
                store16(orig, 16, load32(ctx, 24));
                store32(ctx, 8, 0);
                store32(ctx, 12, 0);
                store32(ctx, 16, 0);
                store32(ctx, 20, u64::from(1_u32.to_be()));
                store32(ctx, 24, u64::from(port.swap_bytes()));
            }
            1
        };
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn getsockname6(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_GETSOCKNAME,
        >,
        port: &u16,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        if get_set_sk_priority(ptr::from_ref(context)) == 0 {
            return bounded(1, 1, 1);
        }
        if load32(ctx, 24) == u64::from(port.swap_bytes()) {
            store32(ctx, 8, u64::from(0xfc000000_u32.to_be()));
            store32(ctx, 12, 0);
            store32(ctx, 16, 0);
            store32(ctx, 20, u64::from(1_u32.to_be()));
            store32(ctx, 24, u64::from(60000_u16.to_be()));
        }
        bounded(1, 1, 1)
    }

    #[inline(never)]
    fn getpeername6(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_GETPEERNAME,
        >,
        port: &u16,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            64,
        ))
        .cast::<u8>();
        let service_mapping = &raw const SERVICE_MAPPING;
        let ctx = ptr::from_mut(context).cast::<u8>();
        if get_set_sk_priority(ptr::from_ref(context)) == 0 {
            return bounded(1, 1, 1);
        }
        if load32(ctx, 24) == u64::from(port.swap_bytes()) {
            let orig = bpf_sk_storage_get(
                service_mapping,
                sk.cast(),
                ptr::null_mut(),
                0,
            );
            if !orig.is_null() {
                store32(ctx, 8, load32(orig, 0));
                store32(ctx, 12, load32(orig, 4));
                store32(ctx, 16, load32(orig, 8));
                store32(ctx, 20, load32(orig, 12));
                store32(ctx, 24, load16(orig, 16));
            }
        }
        bounded(1, 1, 1)
    }

    pending!(connect6, getsockname6, getpeername6 => [LinuxSafe, XDP]);
};

/// `progs/connect_ping.c:24` and `:42`, `connect_v4_prog` and
/// `connect_v6_prog`, over the `.bss` globals `do_bind`, `has_error`,
/// `invocations_v4` and `invocations_v6` (`__u32`): each adds 1 to its
/// `invocations` counter (`__sync_fetch_and_add`, the plain atomic), and
/// where `do_bind` holds nonzero hands `bpf_bind` the 16-byte `struct
/// sockaddr_in` of `sin_family` `AF_INET` and `sin_addr`
/// `bpf_htonl(0x01010101)`, or the 28-byte `struct sockaddr_in6` of
/// `sin6_family` `AF_INET6` and `sin6_addr` `2001:db8::1` (`BINDADDR_V6`,
/// bytes 8 to 24), setting `has_error` to 1 where the bind fails; each
/// returns 1. `prog_tests/connect_ping.c` states `ASSERT_OK_PTR(skel,
/// "skel_load")` on `connect_ping__open_and_load()`: the kernel loads both
/// programs.
const _: () = {
    #[inline(never)]
    fn connect_v4_prog(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_CONNECT,
        >,
        do_bind: &u32,
        has_error: &mut u32,
        invocations_v4: &AtomicU32,
    ) -> u64 {
        let mut sa = [0_u8; 16];
        let pointer = sa.as_mut_ptr();
        store16(pointer, 0, 2);
        store32(pointer, 4, u64::from(0x01010101_u32.to_be()));
        invocations_v4.fetch_add(1, Relaxed);
        if *do_bind != 0
            && bpf_bind(ptr::from_ref(context).cast::<u8>(), sa.as_ptr(), 16)
                .cast_signed()
                != 0
        {
            *has_error = 1;
        }
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn connect_v6_prog(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_CONNECT,
        >,
        do_bind: &u32,
        has_error: &mut u32,
        invocations_v6: &AtomicU32,
    ) -> u64 {
        let mut sa = [0_u8; 28];
        sa[0..2].copy_from_slice(&10_u16.to_ne_bytes());
        sa[8..24].copy_from_slice(&[
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        ]);
        invocations_v6.fetch_add(1, Relaxed);
        if *do_bind != 0
            && bpf_bind(ptr::from_ref(context).cast::<u8>(), sa.as_ptr(), 28)
                .cast_signed()
                != 0
        {
            *has_error = 1;
        }
        bounded(1, 0, 1)
    }

    holds!(connect_v4_prog => [LinuxSafe, XDP]);
    pending!(connect_v6_prog => [LinuxSafe, XDP]);
};

/// `progs/connect_unix_prog.c:13`, `progs/sendmsg_unix_prog.c:13`,
/// `progs/recvmsg_unix_prog.c:13`, `progs/getsockname_unix_prog.c:13` and
/// `progs/getpeername_unix_prog.c:13`, `connect_unix_prog`,
/// `sendmsg_unix_prog`, `recvmsg_unix_prog`, `getsockname_unix_prog` and
/// `getpeername_unix_prog`, with `connect_unix_deny_prog` (`:38`) and
/// `sendmsg_unix_deny_prog` (`:38`): each takes `sa_kern =
/// bpf_cast_to_kern_ctx(ctx)`, hands `bpf_sock_addr_set_sun_path` the
/// `.data` array `SERVUN_REWRITE_ADDRESS` (`"\0bpf_cgroup_unix_test_rewrite"`,
/// 30 bytes) or, for `recvmsg_unix_prog`, `SERVUN_ADDRESS`
/// (`"\0bpf_cgroup_unix_test"`, 22 bytes) with its size less 1, compares
/// `sa_kern->uaddrlen` (32) with `offsetof(struct sockaddr_un, sun_path)`
/// (2) plus that size, and compares the `sun_path` of
/// `bpf_core_cast(sa_kern->uaddr, struct sockaddr_un)` (`uaddr` 8, the type
/// id the loader writes) with the array through `memcmp`, the loads through
/// the cast pointer reading [`bpf_probe_read_kernel`]. The `connect_unix`
/// and `sendmsg_unix` programs return 0 at a failed step and 1 at the end,
/// inside `[0, 1]`; the `recvmsg_unix`, `getsockname_unix` and
/// `getpeername_unix` programs return 1 on every path, the one value their
/// hooks admit. The deny programs return 0. `prog_tests/sock_addr.c` loads
/// each object through `BPF_SKEL_FUNCS` with the attach type of its section
/// and ends the run of the row where the load fails: the kernel loads the seven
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

    #[rustc_macro_transparency = "semiopaque"]
    macro unix_programs($(
        $name:ident @ $attach:ident: [u8; $size:literal] => $fail:literal in $min:literal ..= $max:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name(
                context: &BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, $attach>,
                address: &[u8; $size],
                sockaddr_un_id: u32,
            ) -> u64 {
                let sa_kern = bpf_cast_to_kern_ctx(ptr::from_ref(context).cast::<u8>());
                let unaddrlen: u64 = 2 + $size - 1;
                let r0: u64 = 'exit: {
                    if low32(bpf_sock_addr_set_sun_path(
                        sa_kern,
                        address.as_ptr(),
                        <u64 as From<u32>>::from($size - 1),
                    )).cast_signed() != 0
                    {
                        break 'exit $fail;
                    }
                    if probe(sa_kern.cast::<kernel::BpfSockAddrKern>(), field!(BpfSockAddrKern, uaddrlen), 4) != unaddrlen {
                        break 'exit $fail;
                    }
                    let uaddr = ptr::with_exposed_provenance::<u8>(offset(
                        probe(sa_kern.cast::<kernel::BpfSockAddrKern>(), field!(BpfSockAddrKern, uaddr), 8),
                    ));
                    let sa_kern_unaddr = bpf_rdonly_cast(uaddr, u64::from(sockaddr_un_id));
                    for (i, &byte) in address[..$size - 1].iter().enumerate() {
                        if probe(sa_kern_unaddr.cast::<kernel::SockaddrUn>(), field!(SockaddrUn, sun_path) + i, 1) != u64::from(byte) {
                            break 'exit $fail;
                        }
                    }
                    1
                };
                bounded(r0, $min, $max)
            }
        )+
    }

    unix_programs! {
        connect_unix_prog @ BPF_CGROUP_UNIX_CONNECT: [u8; 30] => 0 in 0..=1;
        sendmsg_unix_prog @ BPF_CGROUP_UNIX_SENDMSG: [u8; 30] => 0 in 0..=1;
        recvmsg_unix_prog @ BPF_CGROUP_UNIX_RECVMSG: [u8; 22] => 1 in 1..=1;
        getsockname_unix_prog @ BPF_CGROUP_UNIX_GETSOCKNAME:
            [u8; 30] => 1 in 1..=1;
        getpeername_unix_prog @ BPF_CGROUP_UNIX_GETPEERNAME:
            [u8; 30] => 1 in 1..=1;
    }

    #[inline(never)]
    fn connect_unix_deny_prog(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UNIX_CONNECT,
        >,
    ) -> u64 {
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn sendmsg_unix_deny_prog(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UNIX_SENDMSG,
        >,
    ) -> u64 {
        bounded(0, 0, 1)
    }

    holds!(connect_unix_deny_prog, sendmsg_unix_deny_prog => [LinuxSafe, XDP]);
    pending!(
        connect_unix_prog,
        sendmsg_unix_prog,
        recvmsg_unix_prog,
        getsockname_unix_prog,
        getpeername_unix_prog,
        => [LinuxSafe, XDP]
    );
};

/// `progs/sendmsg4_prog.c:21` to `:57`, `sendmsg_v4_prog` and
/// `sendmsg_v4_deny_prog`: the `cgroup/sendmsg4` program returns 0 where
/// `ctx->type` differs from `SOCK_DGRAM` or `get_set_sk_priority` answers 0;
/// where `msg_src_ip4` (40) equals `bpf_htonl(0xAC100001U)` or
/// `bpf_htonl(0x00000000U)` it stores `bpf_htonl(0x7f000004U)` there, and
/// returns 0 otherwise; where `user_ip4 >> 24` equals
/// `bpf_htonl(0xC0A801FEU) >> 24` and `user_port` equals `bpf_htons(4040)`
/// it stores `bpf_htonl(0x7f000001U)` and `bpf_htons(4444)`, and returns 0
/// otherwise; it returns 1. The deny program returns 0.
/// `prog_tests/sock_addr.c` loads the object with `expected_attach_type`
/// `BPF_CGROUP_UDP4_SENDMSG`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn sendmsg_v4_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP4_SENDMSG,
        >,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        let r0: u64 = 'exit: {
            if load32(ctx, 32) != 2 {
                break 'exit 0;
            }
            if get_set_sk_priority(ptr::from_ref(context)) == 0 {
                break 'exit 0;
            }
            let msg_src_ip4 = load32(ctx, 40);
            if msg_src_ip4 == u64::from(0xAC100001_u32.to_be())
                || msg_src_ip4 == u64::from(0x00000000_u32.to_be())
            {
                store32(ctx, 40, u64::from(0x7f000004_u32.to_be()));
            } else {
                break 'exit 0;
            }
            if (load32(ctx, 4) >> 24) == u64::from(0xC0A801FE_u32.to_be() >> 24)
                && load32(ctx, 24) == u64::from(4040_u16.to_be())
            {
                store32(ctx, 4, u64::from(0x7f000001_u32.to_be()));
                store32(ctx, 24, u64::from(4444_u16.to_be()));
            } else {
                break 'exit 0;
            }
            1
        };
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sendmsg_v4_deny_prog(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP4_SENDMSG,
        >,
    ) -> u64 {
        bounded(0, 0, 1)
    }

    holds!(sendmsg_v4_deny_prog => [LinuxSafe, XDP]);
    pending!(sendmsg_v4_prog => [LinuxSafe, XDP]);
};

/// `progs/sendmsg4_prog.c:21`, `sendmsg_v4_prog` as "sendmsg4: load prog
/// with wrong expected attach type" of `prog_tests/sock_addr.c:1250` loads
/// it, with `expected_attach_type` `BPF_CGROUP_UDP6_SENDMSG`: the type check
/// and `get_set_sk_priority` pass, and the load of `msg_src_ip4` reads as
/// [`ended`] (`invalid bpf_context access`, `msg_src_ip4` belonging to
/// `BPF_CGROUP_UDP4_SENDMSG` alone). `.expected_result = LOAD_REJECT`: the
/// kernel ends the load.
const _: () = {
    #[inline(never)]
    fn sendmsg_v4_prog(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP4_SENDMSG,
        >,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        if load32(ctx, 32) != 2 {
            return bounded(0, 0, 1);
        }
        if get_set_sk_priority(ptr::from_ref(context)) == 0 {
            return bounded(0, 0, 1);
        }
        ended()
    }

    breaks!(sendmsg_v4_prog => [LinuxSafe, XDP]);
};

/// `progs/sendmsg6_prog.c:27` to `:116`, `sendmsg_v6_prog`,
/// `sendmsg_v6_v4mapped_prog`, `sendmsg_v6_wildcard_prog`,
/// `sendmsg_v6_preserve_dst_prog` and `sendmsg_v6_deny_prog`: the first
/// `cgroup/sendmsg6` program returns 0 where `ctx->type` differs from
/// `SOCK_DGRAM` or `get_set_sk_priority` answers 0; where `msg_src_ip6[3]`
/// (56) equals `bpf_htonl(1)` or `bpf_htonl(0)` it stores `bpf_htonl` of 0,
/// 0, 0 and 6 into `msg_src_ip6[0]` to `msg_src_ip6[3]` (44 to 56), and
/// returns 0 otherwise; where `user_ip6[0]` equals `bpf_htonl(0xFACEB00C)`
/// it stores `bpf_htonl` of 0, 0, 0 and 1 into `user_ip6` and
/// `bpf_htons(6666)` into `user_port`, and returns 0 otherwise; it returns
/// 1. The `v4mapped` and `wildcard` programs store the same source and the
/// destinations `::ffff:192.168.0.4` (`bpf_htonl` of 0, 0, `0x0000FFFF`,
/// `0xc0a80004`) and `::` with the port 6666, returning 1; the
/// `preserve_dst` program returns 1 and the deny program 0.
/// `prog_tests/sock_addr.c` loads the object with `expected_attach_type`
/// `BPF_CGROUP_UDP6_SENDMSG`: the kernel loads the five programs.
const _: () = {
    #[inline(always)]
    fn rewrite_source(
        ctx: *mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP6_SENDMSG,
        >,
    ) {
        let ctx = ctx.cast::<u8>();
        store32(ctx, 44, u64::from(0_u32.to_be()));
        store32(ctx, 48, u64::from(0_u32.to_be()));
        store32(ctx, 52, u64::from(0_u32.to_be()));
        store32(ctx, 56, u64::from(6_u32.to_be()));
    }

    #[inline(always)]
    fn rewrite_destination(
        ctx: *mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP6_SENDMSG,
        >,
        ip6: [u32; 4],
    ) {
        let ctx = ctx.cast::<u8>();
        store32(ctx, 8, u64::from(ip6[0].to_be()));
        store32(ctx, 12, u64::from(ip6[1].to_be()));
        store32(ctx, 16, u64::from(ip6[2].to_be()));
        store32(ctx, 20, u64::from(ip6[3].to_be()));
        store32(ctx, 24, u64::from(6666_u16.to_be()));
    }

    #[inline(never)]
    fn sendmsg_v6_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP6_SENDMSG,
        >,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        let r0: u64 = 'exit: {
            if load32(ctx, 32) != 2 {
                break 'exit 0;
            }
            if get_set_sk_priority(ptr::from_ref(context)) == 0 {
                break 'exit 0;
            }
            let src3 = load32(ctx, 56);
            if src3 == u64::from(1_u32.to_be())
                || src3 == u64::from(0_u32.to_be())
            {
                rewrite_source(ctx.cast());
            } else {
                break 'exit 0;
            }
            if load32(ctx, 8) == u64::from(0xFACEB00C_u32.to_be()) {
                rewrite_destination(ctx.cast(), [0, 0, 0, 1]);
            } else {
                break 'exit 0;
            }
            1
        };
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn sendmsg_v6_v4mapped_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP6_SENDMSG,
        >,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        rewrite_source(ctx.cast());
        rewrite_destination(ctx.cast(), [0, 0, 0x0000FFFF, 0xc0a80004]);
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn sendmsg_v6_wildcard_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP6_SENDMSG,
        >,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        rewrite_source(ctx.cast());
        rewrite_destination(ctx.cast(), [0, 0, 0, 0]);
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn sendmsg_v6_preserve_dst_prog(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP6_SENDMSG,
        >,
    ) -> u64 {
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn sendmsg_v6_deny_prog(
        _context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP6_SENDMSG,
        >,
    ) -> u64 {
        bounded(0, 0, 1)
    }

    holds!(
        sendmsg_v6_v4mapped_prog,
        sendmsg_v6_wildcard_prog,
        sendmsg_v6_preserve_dst_prog,
        sendmsg_v6_deny_prog,
        => [LinuxSafe, XDP]
    );
    pending!(sendmsg_v6_prog => [LinuxSafe, XDP]);
};

/// `progs/sendmsg6_prog.c:27`, `sendmsg_v6_prog` as "sendmsg6: load prog
/// with wrong expected attach type" of `prog_tests/sock_addr.c:1362` loads
/// it, with `expected_attach_type` `BPF_CGROUP_UDP4_SENDMSG`: the type check
/// and `get_set_sk_priority` pass, and the load of `msg_src_ip6[3]` reads as
/// [`ended`] (`invalid bpf_context access`). `.expected_result =
/// LOAD_REJECT`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn sendmsg_v6_prog(
        context: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP6_SENDMSG,
        >,
    ) -> u64 {
        let ctx = ptr::from_ref(context).cast::<u8>();
        if load32(ctx, 32) != 2 {
            return bounded(0, 0, 1);
        }
        if get_set_sk_priority(ptr::from_ref(context)) == 0 {
            return bounded(0, 0, 1);
        }
        ended()
    }

    breaks!(sendmsg_v6_prog => [LinuxSafe, XDP]);
};

/// `progs/recvmsg4_prog.c:16` and `progs/recvmsg6_prog.c:19`,
/// `recvmsg4_prog` and `recvmsg6_prog`: each `cgroup/recvmsg4` or
/// `cgroup/recvmsg6` program returns 1 where `ctx->sk` is null, where
/// `sk->family` differs from `AF_INET` or `AF_INET6`, where `ctx->type` is
/// neither `SOCK_STREAM` nor `SOCK_DGRAM` and where `get_set_sk_priority`
/// answers 0, and otherwise stores `bpf_htonl(0xc0a801feU)` into `user_ip4`
/// or `bpf_htonl` of `0xfaceb00c`, `0x12345678`, `0x00000000` and
/// `0x0000abcd` into `user_ip6`, and `bpf_htons(4040)` or `bpf_htons(6060)`
/// into `user_port`, returning 1, the one value the hooks admit.
/// `prog_tests/sock_addr.c` loads both objects with their attach types: the
/// kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn recvmsg4_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP4_RECVMSG,
        >,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            64,
        ))
        .cast::<u8>();
        let ctx = ptr::from_mut(context).cast::<u8>();
        'exit: {
            if sk.is_null() {
                break 'exit;
            }
            if load32(sk, 4) != 2 {
                break 'exit;
            }
            let ty = load32(ctx, 32);
            if ty != 1 && ty != 2 {
                break 'exit;
            }
            if get_set_sk_priority(ptr::from_ref(context)) == 0 {
                break 'exit;
            }
            store32(ctx, 4, u64::from(0xc0a801fe_u32.to_be()));
            store32(ctx, 24, u64::from(4040_u16.to_be()));
        }
        bounded(1, 1, 1)
    }

    #[inline(never)]
    fn recvmsg6_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_UDP6_RECVMSG,
        >,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            64,
        ))
        .cast::<u8>();
        let ctx = ptr::from_mut(context).cast::<u8>();
        'exit: {
            if sk.is_null() {
                break 'exit;
            }
            if load32(sk, 4) != 10 {
                break 'exit;
            }
            let ty = load32(ctx, 32);
            if ty != 1 && ty != 2 {
                break 'exit;
            }
            if get_set_sk_priority(ptr::from_ref(context)) == 0 {
                break 'exit;
            }
            store32(ctx, 8, u64::from(0xfaceb00c_u32.to_be()));
            store32(ctx, 12, u64::from(0x12345678_u32.to_be()));
            store32(ctx, 16, u64::from(0x00000000_u32.to_be()));
            store32(ctx, 20, u64::from(0x0000abcd_u32.to_be()));
            store32(ctx, 24, u64::from(6060_u16.to_be()));
        }
        bounded(1, 1, 1)
    }

    pending!(recvmsg4_prog, recvmsg6_prog => [LinuxSafe, XDP]);
};

/// `progs/getsockname4_prog.c:17`, `progs/getsockname6_prog.c:20`,
/// `progs/getpeername4_prog.c:17` and `progs/getpeername6_prog.c:20`,
/// `getsockname_v4_prog`, `getsockname_v6_prog`, `getpeername_v4_prog` and
/// `getpeername_v6_prog`: each stores `bpf_htonl(0xc0a801fe)` into
/// `user_ip4`, or `bpf_htonl` of `0xfaceb00c`, `0x12345678`, `0x00000000`
/// and `0x0000abcd` into `user_ip6`, and `bpf_htons(4040)` or
/// `bpf_htons(6060)` into `user_port`, and returns 1.
/// `prog_tests/sock_addr.c` loads the four objects with their attach types:
/// the kernel loads the four programs.
const _: () = {
    #[inline(always)]
    fn rewrite4<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32>(
        context: &mut BpfSockAddr<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        store32(ctx, 4, u64::from(0xc0a801fe_u32.to_be()));
        store32(ctx, 24, u64::from(4040_u16.to_be()));
        bounded(1, 1, 1)
    }

    #[inline(always)]
    fn rewrite6<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32>(
        context: &mut BpfSockAddr<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        store32(ctx, 8, u64::from(0xfaceb00c_u32.to_be()));
        store32(ctx, 12, u64::from(0x12345678_u32.to_be()));
        store32(ctx, 16, u64::from(0x00000000_u32.to_be()));
        store32(ctx, 20, u64::from(0x0000abcd_u32.to_be()));
        store32(ctx, 24, u64::from(6060_u16.to_be()));
        bounded(1, 1, 1)
    }

    #[inline(never)]
    fn getsockname_v4_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_GETSOCKNAME,
        >,
    ) -> u64 {
        rewrite4(context)
    }

    #[inline(never)]
    fn getsockname_v6_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_GETSOCKNAME,
        >,
    ) -> u64 {
        rewrite6(context)
    }

    #[inline(never)]
    fn getpeername_v4_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET4_GETPEERNAME,
        >,
    ) -> u64 {
        rewrite4(context)
    }

    #[inline(never)]
    fn getpeername_v6_prog(
        context: &mut BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_GETPEERNAME,
        >,
    ) -> u64 {
        rewrite6(context)
    }

    holds!(
        getsockname_v4_prog,
        getsockname_v6_prog,
        getpeername_v4_prog,
        getpeername_v6_prog,
        => [LinuxSafe, XDP]
    );
};

/// `progs/sock_addr_kern.c:9` to `:63`, `init_sock`, `close_sock`,
/// `kernel_connect`, `kernel_bind`, `kernel_listen`, `kernel_sendmsg`,
/// `sock_sendmsg`, `kernel_getsockname` and `kernel_getpeername`: each
/// `syscall` program hands its context (`struct init_sock_args`, `struct
/// addr_args` or `struct sendmsg_args`) to the `bpf_testmod` kfunc of its
/// name and returns the answer of the kfunc, or 0 for `init_sock` and
/// `close_sock`. `prog_tests/sock_addr.c` states `ASSERT_OK_PTR(skel,
/// "skel")` on `sock_addr_kern__open_and_load()`: the kernel loads the nine
/// programs.
const _: () = {
    #[inline(never)]
    fn init_sock(args: &mut Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        bpf_kfunc_init_sock(ptr::from_mut(args).cast::<u8>());
        0
    }

    #[inline(never)]
    fn close_sock(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        bpf_kfunc_close_sock();
        0
    }

    #[inline(never)]
    fn kernel_connect(args: &mut Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        i64::from(
            low32(bpf_kfunc_call_kernel_connect(
                ptr::from_mut(args).cast::<u8>(),
            ))
            .cast_signed(),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn kernel_bind(args: &mut Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        i64::from(
            low32(bpf_kfunc_call_kernel_bind(ptr::from_mut(args).cast::<u8>()))
                .cast_signed(),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn kernel_listen(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        i64::from(low32(bpf_kfunc_call_kernel_listen()).cast_signed())
            .cast_unsigned()
    }

    #[inline(never)]
    fn kernel_sendmsg(args: &mut Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        i64::from(
            low32(bpf_kfunc_call_kernel_sendmsg(
                ptr::from_mut(args).cast::<u8>(),
            ))
            .cast_signed(),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn sock_sendmsg(args: &mut Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        i64::from(
            low32(bpf_kfunc_call_sock_sendmsg(
                ptr::from_mut(args).cast::<u8>(),
            ))
            .cast_signed(),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn kernel_getsockname(args: &mut Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        i64::from(
            low32(bpf_kfunc_call_kernel_getsockname(
                ptr::from_mut(args).cast::<u8>(),
            ))
            .cast_signed(),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn kernel_getpeername(args: &mut Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        i64::from(
            low32(bpf_kfunc_call_kernel_getpeername(
                ptr::from_mut(args).cast::<u8>(),
            ))
            .cast_signed(),
        )
        .cast_unsigned()
    }

    holds!(close_sock, kernel_listen => [LinuxSafe, XDP]);
    pending!(
        init_sock,
        kernel_connect,
        kernel_bind,
        kernel_sendmsg,
        sock_sendmsg,
        kernel_getsockname,
        kernel_getpeername,
        => [LinuxSafe, XDP]
    );
};

/// `progs/sockopt_inherit.c:36` to `:108`, `_getsockopt` and `_setsockopt`,
/// over the `.bss` global `__s32 page_size` and the three
/// `BPF_MAP_TYPE_SK_STORAGE` maps `cloned1_map`, `cloned2_map` and
/// `listener_only_map` of the 1-byte `struct sockopt_inherit`: where
/// `ctx->level` (24) differs from `SOL_CUSTOM` (`0xdeadbeef`) each program
/// stores 0 into `ctx->optlen` (32) where `optlen` passes `page_size`
/// (signed) and returns 1; otherwise it returns 0 where `optval + 1` passes
/// `optval_end`, takes `get_storage(ctx)` (the storage of `ctx->sk` in
/// `cloned1_map` for `ctx->optname` (28) `CUSTOM_INHERIT1` (0), in
/// `cloned2_map` for `CUSTOM_INHERIT2` (1) and in `listener_only_map`
/// otherwise, each with `BPF_SK_STORAGE_GET_F_CREATE`), returns 0 for null,
/// and then `_getsockopt` stores 0 into `ctx->retval` (36), the value into
/// `optval[0]` and 1 into `optlen`, while `_setsockopt` stores `optval[0]`
/// into the value and -1 into `optlen`, each returning 1.
/// `prog_tests/sockopt_inherit.c` states `ASSERT_OK_PTR(obj, "skel-load")`
/// on `sockopt_inherit__open_and_load()`: the kernel loads both programs.
const _: () = {
    static CLONED1_MAP: BpfMap = BpfMap::new(
        BPF_MAP_TYPE_SK_STORAGE,
        4,
        1,
        0,
        BPF_F_NO_PREALLOC | BPF_F_CLONE,
    );
    static CLONED2_MAP: BpfMap = BpfMap::new(
        BPF_MAP_TYPE_SK_STORAGE,
        4,
        1,
        0,
        BPF_F_NO_PREALLOC | BPF_F_CLONE,
    );
    static LISTENER_ONLY_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 1, 0, BPF_F_NO_PREALLOC);

    #[inline(always)]
    fn get_storage<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32>(
        ctx: *const BpfSockopt<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
        cloned1_map: &'static BpfMap,
        cloned2_map: &'static BpfMap,
        listener_only_map: &'static BpfMap,
    ) -> *mut u8 {
        let ctx = ctx.cast::<u8>();
        let sk = kernel_pointer::<Socket>(load64(ctx, 0));
        let optname = low32(load32(ctx, 28));
        if optname == 0 {
            bpf_sk_storage_get(cloned1_map, sk.cast(), ptr::null_mut(), 1)
        } else if optname == 1 {
            bpf_sk_storage_get(cloned2_map, sk.cast(), ptr::null_mut(), 1)
        } else {
            bpf_sk_storage_get(listener_only_map, sk.cast(), ptr::null_mut(), 1)
        }
    }

    #[inline(always)]
    fn out<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32>(
        ctx: *mut BpfSockopt<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
        page_size: &i32,
    ) -> u64 {
        let ctx = ctx.cast::<u8>();
        if low32(load32(ctx, 32)).cast_signed() > *page_size {
            store32(ctx, 32, 0);
        }
        1
    }

    #[inline(never)]
    fn _getsockopt(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
        optval: &mut [u8],
        page_size: &i32,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        let range = optval.as_mut_ptr_range();
        let optval_end = range.end;
        let optval = range.start;
        let r0: u64 = 'exit: {
            if low32(load32(ctx, 24)) != 0xdeadbeef {
                break 'exit out(
                    ctx.cast::<BpfSockopt<
                        BPF_PROG_TYPE_CGROUP_SOCKOPT,
                        BPF_CGROUP_GETSOCKOPT,
                    >>(),
                    page_size,
                );
            }
            if optval.wrapping_add(1) > optval_end {
                break 'exit 0;
            }
            let storage = get_storage(
                ctx.cast::<BpfSockopt<
                    BPF_PROG_TYPE_CGROUP_SOCKOPT,
                    BPF_CGROUP_GETSOCKOPT,
                >>(),
                &CLONED1_MAP,
                &CLONED2_MAP,
                &LISTENER_ONLY_MAP,
            );
            if storage.is_null() {
                break 'exit 0;
            }
            store32(ctx, 36, 0);
            store8(optval, 0, load8(storage, 0));
            store32(ctx, 32, 1);
            1
        };
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn _setsockopt(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_SETSOCKOPT,
        >,
        optval: &[u8],
        page_size: &i32,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        let range = optval.as_ptr_range();
        let optval_end = range.end;
        let optval = range.start;
        let r0: u64 = 'exit: {
            if low32(load32(ctx, 24)) != 0xdeadbeef {
                break 'exit out(
                    ctx.cast::<BpfSockopt<
                        BPF_PROG_TYPE_CGROUP_SOCKOPT,
                        BPF_CGROUP_SETSOCKOPT,
                    >>(),
                    page_size,
                );
            }
            if optval.wrapping_add(1) > optval_end {
                break 'exit 0;
            }
            let storage = get_storage(
                ctx.cast::<BpfSockopt<
                    BPF_PROG_TYPE_CGROUP_SOCKOPT,
                    BPF_CGROUP_SETSOCKOPT,
                >>(),
                &CLONED1_MAP,
                &CLONED2_MAP,
                &LISTENER_ONLY_MAP,
            );
            if storage.is_null() {
                break 'exit 0;
            }
            store8(storage, 0, load8(optval, 0));
            store32(ctx, 32, u64::from((-1_i32).cast_unsigned()));
            1
        };
        bounded(r0, 0, 1)
    }

    pending!(_getsockopt, _setsockopt => [LinuxSafe, XDP]);
};

/// `progs/sockopt_multi.c:11` to `:89`, `_getsockopt_child`,
/// `_getsockopt_parent` and `_setsockopt`, over `__s32 page_size`: where
/// `ctx->level` differs from `SOL_IP` (0) or `ctx->optname` from `IP_TOS`
/// (1) each program stores 0 into `optlen` where `optlen` passes
/// `page_size` and returns 1; otherwise it returns 0 where `optval + 1`
/// passes `optval_end`; the `getsockopt` programs return 0 where
/// `optval[0]` differs from `0x80` (child) or `0x90` (parent), and store 0
/// into `retval`, `0x90` or `0xA0` into `optval[0]` and 1 into `optlen`;
/// the `setsockopt` program adds `0x10` to `optval[0]` and stores 1 into
/// `optlen`; each returns 1. `prog_tests/sockopt_multi.c` states
/// `ASSERT_OK_PTR(obj, "skel-load")` on `sockopt_multi__open_and_load()`:
/// the kernel loads the three programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro getsockopt($($name:ident: $expected:literal => $value:literal;)+) {
        $(
            #[inline(never)]
            fn $name(
                context: &mut BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT>,
                optval: &mut [u8],
                page_size: &i32,
            ) -> u64 {
                let context = ptr::from_mut(context).cast::<u8>();
                let ctx = context;
                let range = optval.as_mut_ptr_range();
                let optval_end = range.end;
                let optval = range.start;
                let r0: u64 = 'exit: {
                    if low32(load32(ctx, 24)) != 0 || low32(load32(ctx, 28)) != 1 {
                        if low32(load32(ctx, 32)).cast_signed() > *page_size {
                            store32(ctx, 32, 0);
                        }
                        break 'exit 1;
                    }
                    if optval.wrapping_add(1) > optval_end {
                        break 'exit 0;
                    }
                    if load8(optval, 0) != $expected {
                        break 'exit 0;
                    }
                    store32(ctx, 36, 0);
                    store8(optval, 0, $value);
                    store32(ctx, 32, 1);
                    1
                };
                bounded(r0, 0, 1)
            }
        )+
    }

    getsockopt! {
        _getsockopt_child: 0x80 => 0x90;
        _getsockopt_parent: 0x90 => 0xA0;
    }

    #[inline(never)]
    fn _setsockopt(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_SETSOCKOPT,
        >,
        optval: &mut [u8],
        page_size: &i32,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        let range = optval.as_mut_ptr_range();
        let optval_end = range.end;
        let optval = range.start;
        let r0: u64 = 'exit: {
            if low32(load32(ctx, 24)) != 0 || low32(load32(ctx, 28)) != 1 {
                if low32(load32(ctx, 32)).cast_signed() > *page_size {
                    store32(ctx, 32, 0);
                }
                break 'exit 1;
            }
            if optval.wrapping_add(1) > optval_end {
                break 'exit 0;
            }
            store8(
                optval,
                0,
                u64::from(low8(load8(optval, 0)).wrapping_add(0x10)),
            );
            store32(ctx, 32, 1);
            1
        };
        bounded(r0, 0, 1)
    }

    pending!(
        _getsockopt_child,
        _getsockopt_parent,
        _setsockopt,
        => [LinuxSafe, XDP]
    );
};

/// `progs/sockopt_qos_to_cc.c:17`, `sockopt_qos_to_cc`: the
/// `cgroup/setsockopt` program stores 0 into `optlen` where `optlen` passes
/// the `__s32` `page_size` and returns 1 unless `ctx->level` equals
/// `SOL_IPV6` (41) and `ctx->optname` `IPV6_TCLASS` (67); otherwise it
/// returns 0 where the 4-byte `optval + 1` passes `optval_end`, where
/// `bpf_getsockopt(ctx->sk, SOL_TCP, TCP_CONGESTION, &buf, sizeof(buf))`
/// (16 bytes) fails or where `bpf_strncmp(buf, sizeof(buf), cc_cubic)`
/// answers nonzero, `cc_cubic` and `cc_reno` the 16-byte `.rodata` arrays
/// `"cubic"` and `"reno"`; where `*optval` equals `0x2d` it returns 0 where
/// `bpf_setsockopt(ctx->sk, SOL_TCP, TCP_CONGESTION, &cc_reno,
/// sizeof(cc_reno))` fails; it returns 1. `prog_tests/sockopt_qos_to_cc.c`
/// states `ASSERT_OK_PTR(skel, "skel")` on
/// `sockopt_qos_to_cc__open_and_load()`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn sockopt_qos_to_cc(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_SETSOCKOPT,
        >,
        optval: &[u8],
        cc_reno: &[u8; 16],
        cc_cubic: &[u8; 16],
        page_size: &i32,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ))
        .cast::<u8>();
        let ctx = ptr::from_mut(context).cast::<u8>();
        let range = optval.as_ptr_range();
        let optval_end = range.end;
        let optval = range.start;
        let r0: u64 = 'exit: {
            if low32(load32(ctx, 24)) != 41 || low32(load32(ctx, 28)) != 67 {
                if low32(load32(ctx, 32)).cast_signed() > *page_size {
                    store32(ctx, 32, 0);
                }
                break 'exit 1;
            }
            if optval.wrapping_add(4) > optval_end {
                break 'exit 0;
            }
            let mut buf = [0_u8; 16];
            if bpf_getsockopt(sk, 6, 13, buf.as_mut_ptr(), 16).cast_signed()
                != 0
            {
                break 'exit 0;
            }
            if bpf_strncmp(buf.as_ptr(), 16, cc_cubic.as_ptr()).cast_signed()
                != 0
            {
                break 'exit 0;
            }
            if low32(load32(optval, 0)) == 0x2d
                && bpf_setsockopt(sk, 6, 13, cc_reno.as_ptr(), 16).cast_signed()
                    != 0
            {
                break 'exit 0;
            }
            1
        };
        bounded(r0, 0, 1)
    }

    pending!(sockopt_qos_to_cc => [LinuxSafe, XDP]);
};

/// `progs/sockopt_sk.c:26` to `:252`, `_getsockopt` and `_setsockopt`, over
/// the `.bss` global `int page_size` and the `BPF_MAP_TYPE_SK_STORAGE` map
/// `socket_storage_map` of the 1-byte `struct sockopt_sk`. `_getsockopt`
/// goes to `out` for a non-null `ctx->sk` of `family` `AF_NETLINK` (16);
/// returns 0 where `bpf_get_netns_cookie(NULL)` or
/// `bpf_get_netns_cookie(ctx)` answers 0; goes to `out` for `SOL_IP`
/// (0)/`IP_TOS` (1), `SOL_SOCKET` (1)/`SO_SNDBUF` (7) and `SOL_TCP`
/// (6)/`TCP_CONGESTION` (13); for `SOL_TCP`/`TCP_ZEROCOPY_RECEIVE` (35)
/// returns 0 where `optval + sizeof(__u64)` passes `optval_end` or the
/// `address` (0) of the `struct tcp_zerocopy_receive` at `optval` holds
/// nonzero, and goes to `out`; for `SOL_IP`/`IP_FREEBIND` (15) returns 0
/// where `optval + 1` passes `optval_end`, stores 0 into `retval`, `0x55`
/// into `optval[0]` and 1 into `optlen`, and returns 0 where `optval_end -
/// optval` differs from `page_size` and 1 otherwise; returns 0 for a level
/// other than `SOL_CUSTOM` (`0xdeadbeef`) and where `optval + 1` passes
/// `optval_end`; takes the storage of `ctx->sk` with
/// `BPF_SK_STORAGE_GET_F_CREATE`, returns 0 for null and for a zero
/// `ctx->retval`, and stores 0 into `retval`, the value into `optval[0]`
/// and 1 into `optlen`, returning 1. `_setsockopt` goes to `out` for
/// `AF_NETLINK`; for a socket of `family` `AF_INET` and `type` `SOCK_RAW`
/// (3, at 8 of `struct bpf_sock`) takes `bpf_tcp_sock(sk)` and, where it
/// answers non-null, reads `TCP_SAVED_SYN` (28) into the 60-byte local
/// `saved_syn` and goes to `consumed`, going to `out` otherwise; checks the
/// two netns cookies; stores 0 into `optlen` and returns 1 for
/// `SOL_IP`/`IP_TOS`; for `SOL_SOCKET`/`SO_SNDBUF` returns 0 where `optval +
/// sizeof(__u32)` passes `optval_end`, stores `0x55AA` into the 4 bytes at
/// `optval` and 4 into `optlen`, and returns 1; for
/// `SOL_TCP`/`TCP_CONGESTION` returns 0 where `optval + 5` passes
/// `optval_end`, copies `"cubic"` (5 bytes) into `optval`, stores 5 into
/// `optlen` and returns 1; for `SOL_IP`/`IP_FREEBIND` returns 0 where
/// `optlen` differs from `page_size * 2` or `optval + 1` passes
/// `optval_end`, stores 0 into `optval[0]` and 1 into `optlen`, and returns
/// 0 where `optval_end - optval` differs from `page_size` and 1 otherwise;
/// returns 0 for a level other than `SOL_CUSTOM` and where `optval + 1`
/// passes `optval_end`; takes the storage, returns 0 for null and stores
/// `optval[0]` into it; at `consumed` stores -1 into `optlen` and returns 1.
/// At `out` each stores 0 into `optlen` where `optlen` passes `page_size`
/// and returns 1. `prog_tests/sockopt_sk.c` states `ASSERT_OK_PTR(skel,
/// "skel_load")` on `sockopt_sk__open_and_load()`: the kernel loads both
/// programs.
const _: () = {
    static SOCKET_STORAGE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 1, 0, BPF_F_NO_PREALLOC);

    #[inline(always)]
    fn out<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32>(
        ctx: *mut BpfSockopt<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
        page_size: &i32,
    ) -> u64 {
        let ctx = ctx.cast::<u8>();
        if low32(load32(ctx, 32)).cast_signed() > *page_size {
            store32(ctx, 32, 0);
        }
        1
    }

    #[inline(always)]
    fn option<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32>(
        ctx: *const BpfSockopt<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
        level: u32,
        optname: u32,
    ) -> bool {
        let ctx = ctx.cast::<u8>();
        low32(load32(ctx, 24)) == level && low32(load32(ctx, 28)) == optname
    }

    #[inline(always)]
    fn length(start: *const u8, end: *const u8) -> i64 {
        address(end).wrapping_sub(address(start)).cast_signed()
    }

    #[inline(never)]
    fn _getsockopt(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
        optval: &mut [u8],
        page_size: &i32,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ))
        .cast::<u8>();
        let socket_storage_map = &raw const SOCKET_STORAGE_MAP;
        let ctx = ptr::from_mut(context).cast::<u8>();
        let range = optval.as_mut_ptr_range();
        let optval_end = range.end;
        let optval = range.start;
        let r0: u64 = 'exit: {
            if !sk.is_null() && load32(sk, 4) == 16 {
                break 'exit out(
                    ctx.cast::<BpfSockopt<
                        BPF_PROG_TYPE_CGROUP_SOCKOPT,
                        BPF_CGROUP_GETSOCKOPT,
                    >>(),
                    page_size,
                );
            }
            if bpf_get_netns_cookie(ptr::null()) == 0 {
                break 'exit 0;
            }
            if bpf_get_netns_cookie(ctx) == 0 {
                break 'exit 0;
            }
            if option(
                ctx.cast::<BpfSockopt<
                    BPF_PROG_TYPE_CGROUP_SOCKOPT,
                    BPF_CGROUP_GETSOCKOPT,
                >>(),
                0,
                1,
            ) || option(
                ctx.cast::<BpfSockopt<
                    BPF_PROG_TYPE_CGROUP_SOCKOPT,
                    BPF_CGROUP_GETSOCKOPT,
                >>(),
                1,
                7,
            ) || option(
                ctx.cast::<BpfSockopt<
                    BPF_PROG_TYPE_CGROUP_SOCKOPT,
                    BPF_CGROUP_GETSOCKOPT,
                >>(),
                6,
                13,
            ) {
                break 'exit out(
                    ctx.cast::<BpfSockopt<
                        BPF_PROG_TYPE_CGROUP_SOCKOPT,
                        BPF_CGROUP_GETSOCKOPT,
                    >>(),
                    page_size,
                );
            }
            if option(
                ctx.cast::<BpfSockopt<
                    BPF_PROG_TYPE_CGROUP_SOCKOPT,
                    BPF_CGROUP_GETSOCKOPT,
                >>(),
                6,
                35,
            ) {
                if optval.wrapping_add(8) > optval_end {
                    break 'exit 0;
                }
                if load64(optval, 0) != 0 {
                    break 'exit 0;
                }
                break 'exit out(
                    ctx.cast::<BpfSockopt<
                        BPF_PROG_TYPE_CGROUP_SOCKOPT,
                        BPF_CGROUP_GETSOCKOPT,
                    >>(),
                    page_size,
                );
            }
            if option(
                ctx.cast::<BpfSockopt<
                    BPF_PROG_TYPE_CGROUP_SOCKOPT,
                    BPF_CGROUP_GETSOCKOPT,
                >>(),
                0,
                15,
            ) {
                if optval.wrapping_add(1) > optval_end {
                    break 'exit 0;
                }
                store32(ctx, 36, 0);
                store8(optval, 0, 0x55);
                store32(ctx, 32, 1);
                if length(optval, optval_end) != i64::from(*page_size) {
                    break 'exit 0;
                }
                break 'exit 1;
            }
            if low32(load32(ctx, 24)) != 0xdeadbeef {
                break 'exit 0;
            }
            if optval.wrapping_add(1) > optval_end {
                break 'exit 0;
            }
            let storage = bpf_sk_storage_get(
                socket_storage_map,
                sk.cast(),
                ptr::null_mut(),
                1,
            );
            if storage.is_null() {
                break 'exit 0;
            }
            if load32(ctx, 36) == 0 {
                break 'exit 0;
            }
            store32(ctx, 36, 0);
            store8(optval, 0, load8(storage, 0));
            store32(ctx, 32, 1);
            1
        };
        bounded(r0, 0, 1)
    }

    #[inline(never)]
    fn _setsockopt(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_SETSOCKOPT,
        >,
        optval: &mut [u8],
        page_size: &i32,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ))
        .cast::<u8>();
        let socket_storage_map = &raw const SOCKET_STORAGE_MAP;
        let ctx = ptr::from_mut(context).cast::<u8>();
        let range = optval.as_mut_ptr_range();
        let optval_end = range.end;
        let optval = range.start;
        let r0: u64 = 'exit: {
            'consumed: {
                if !sk.is_null() && load32(sk, 4) == 16 {
                    break 'exit out(
                        ctx.cast::<BpfSockopt<
                            BPF_PROG_TYPE_CGROUP_SOCKOPT,
                            BPF_CGROUP_SETSOCKOPT,
                        >>(),
                        page_size,
                    );
                }
                if !sk.is_null() && load32(sk, 4) == 2 && load32(sk, 8) == 3 {
                    let tp = bpf_tcp_sock(sk.cast());
                    if !tp.is_null() {
                        let mut saved_syn = [0_u8; 60];
                        bpf_getsockopt(sk, 6, 28, saved_syn.as_mut_ptr(), 60);
                        break 'consumed;
                    }
                    break 'exit out(
                        ctx.cast::<BpfSockopt<
                            BPF_PROG_TYPE_CGROUP_SOCKOPT,
                            BPF_CGROUP_SETSOCKOPT,
                        >>(),
                        page_size,
                    );
                }
                if bpf_get_netns_cookie(ptr::null()) == 0 {
                    break 'exit 0;
                }
                if bpf_get_netns_cookie(ctx) == 0 {
                    break 'exit 0;
                }
                if option(
                    ctx.cast::<BpfSockopt<
                        BPF_PROG_TYPE_CGROUP_SOCKOPT,
                        BPF_CGROUP_SETSOCKOPT,
                    >>(),
                    0,
                    1,
                ) {
                    store32(ctx, 32, 0);
                    break 'exit 1;
                }
                if option(
                    ctx.cast::<BpfSockopt<
                        BPF_PROG_TYPE_CGROUP_SOCKOPT,
                        BPF_CGROUP_SETSOCKOPT,
                    >>(),
                    1,
                    7,
                ) {
                    if optval.wrapping_add(4) > optval_end {
                        break 'exit 0;
                    }
                    store32(optval, 0, 0x55AA);
                    store32(ctx, 32, 4);
                    break 'exit 1;
                }
                if option(
                    ctx.cast::<BpfSockopt<
                        BPF_PROG_TYPE_CGROUP_SOCKOPT,
                        BPF_CGROUP_SETSOCKOPT,
                    >>(),
                    6,
                    13,
                ) {
                    if optval.wrapping_add(5) > optval_end {
                        break 'exit 0;
                    }
                    for (i, &byte) in b"cubic".iter().enumerate() {
                        store8(optval.wrapping_add(i), 0, u64::from(byte));
                    }
                    store32(ctx, 32, 5);
                    break 'exit 1;
                }
                if option(
                    ctx.cast::<BpfSockopt<
                        BPF_PROG_TYPE_CGROUP_SOCKOPT,
                        BPF_CGROUP_SETSOCKOPT,
                    >>(),
                    0,
                    15,
                ) {
                    if low32(load32(ctx, 32)).cast_signed()
                        != page_size.wrapping_mul(2)
                    {
                        break 'exit 0;
                    }
                    if optval.wrapping_add(1) > optval_end {
                        break 'exit 0;
                    }
                    store8(optval, 0, 0);
                    store32(ctx, 32, 1);
                    if length(optval, optval_end) != i64::from(*page_size) {
                        break 'exit 0;
                    }
                    break 'exit 1;
                }
                if low32(load32(ctx, 24)) != 0xdeadbeef {
                    break 'exit 0;
                }
                if optval.wrapping_add(1) > optval_end {
                    break 'exit 0;
                }
                let storage = bpf_sk_storage_get(
                    socket_storage_map,
                    sk.cast(),
                    ptr::null_mut(),
                    1,
                );
                if storage.is_null() {
                    break 'exit 0;
                }
                store8(storage, 0, load8(optval, 0));
            }
            store32(ctx, 32, u64::from((-1_i32).cast_unsigned()));
            1
        };
        bounded(r0, 0, 1)
    }

    pending!(_getsockopt, _setsockopt => [LinuxSafe, XDP]);
};

/// `progs/cgroup_getset_retval_getsockopt.c:18` to `:56`, `get_retval`,
/// `set_eisconn` and `clear_retval`, over the `.bss` globals
/// `invocations`, `assertion_error`, `retval_value`, `ctx_retval_value` and
/// `page_size` (`__u32`): `get_retval` stores `bpf_get_retval()` into
/// `retval_value` and `ctx->retval` into `ctx_retval_value`; `set_eisconn`
/// sets `assertion_error` where `bpf_set_retval(-EISCONN)` (-106) answers
/// nonzero; `clear_retval` stores 0 into `ctx->retval`; each adds 1 to
/// `invocations` (`__sync_fetch_and_add`), stores 0 into `optlen` where
/// `optlen` passes the unsigned `page_size` (an unsigned comparison of the
/// `__s32` field) and returns 1. `prog_tests/cgroup_getset_retval.c`
/// states `ASSERT_OK_PTR(obj, "skel-load")` on
/// `cgroup_getset_retval_getsockopt__open_and_load()`: the kernel loads the
/// three programs.
const _: () = {
    #[inline(always)]
    fn out(
        ctx: *mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
        page_size: &u32,
    ) {
        let ctx = ctx.cast::<u8>();
        if low32(load32(ctx, 32)) > *page_size {
            store32(ctx, 32, 0);
        }
    }

    #[inline(never)]
    fn get_retval(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
        invocations: &AtomicU32,
        retval_value: &mut u32,
        ctx_retval_value: &mut u32,
        page_size: &u32,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        *retval_value = low32(bpf_get_retval()).cast_signed().cast_unsigned();
        *ctx_retval_value = low32(load32(ctx, 36));
        invocations.fetch_add(1, Relaxed);
        out(ctx.cast::<BpfSockopt< BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT, >>(), page_size);
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn set_eisconn(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
        invocations: &AtomicU32,
        assertion_error: &mut u32,
        page_size: &u32,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        invocations.fetch_add(1, Relaxed);
        if low32(bpf_set_retval((-106_i64).cast_unsigned())).cast_signed() != 0
        {
            *assertion_error = 1;
        }
        out(ctx.cast::<BpfSockopt< BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT, >>(), page_size);
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn clear_retval(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
        invocations: &AtomicU32,
        page_size: &u32,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        invocations.fetch_add(1, Relaxed);
        store32(ctx, 36, 0);
        out(ctx.cast::<BpfSockopt< BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT, >>(), page_size);
        bounded(1, 0, 1)
    }

    holds!(get_retval, set_eisconn, clear_retval => [LinuxSafe, XDP]);
};

/// `progs/cgroup_getset_retval_setsockopt.c:17` to `:68`, `get_retval`,
/// `set_eunatch`, `set_eisconn` and `legacy_eperm`, over `invocations`,
/// `assertion_error`, `retval_value` (`__u32`) and `page_size` (`__s32`):
/// `get_retval` stores `bpf_get_retval()` into `retval_value`; `set_eunatch`
/// and `set_eisconn` set `assertion_error` where `bpf_set_retval(-EUNATCH)`
/// (-49) or `bpf_set_retval(-EISCONN)` (-106) answers nonzero; each adds 1
/// to `invocations`, stores 0 into `optlen` where `optlen` passes
/// `page_size` (signed), and returns 1 (`get_retval`) or 0.
/// `prog_tests/cgroup_getset_retval.c` states `ASSERT_OK_PTR(obj,
/// "skel-load")` on `cgroup_getset_retval_setsockopt__open_and_load()`: the
/// kernel loads the four programs.
const _: () = {
    #[inline(always)]
    fn out(
        ctx: *mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_SETSOCKOPT,
        >,
        page_size: &i32,
    ) {
        let ctx = ctx.cast::<u8>();
        if low32(load32(ctx, 32)).cast_signed() > *page_size {
            store32(ctx, 32, 0);
        }
    }

    #[inline(never)]
    fn get_retval(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_SETSOCKOPT,
        >,
        invocations: &AtomicU32,
        retval_value: &mut u32,
        page_size: &i32,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        *retval_value = low32(bpf_get_retval()).cast_signed().cast_unsigned();
        invocations.fetch_add(1, Relaxed);
        out(ctx.cast(), page_size);
        bounded(1, 0, 1)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro set_retval($($name:ident: $retval:literal;)+) {
        $(
            #[inline(never)]
            fn $name(
                context: &mut BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>,
                invocations: &AtomicU32,
                assertion_error: &mut u32,
                page_size: &i32,
            ) -> u64 {
                let context = ptr::from_mut(context).cast::<u8>();
                let ctx = context;
                invocations.fetch_add(1, Relaxed);
                if low32(bpf_set_retval(i64::from($retval).cast_unsigned())).cast_signed() != 0 {
                    *assertion_error = 1;
                }
                out(ctx.cast(), page_size);
                bounded(0, 0, 1)
            }
        )+
    }

    set_retval! {
        set_eunatch: -49;
        set_eisconn: -106;
    }

    #[inline(never)]
    fn legacy_eperm(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_SETSOCKOPT,
        >,
        invocations: &AtomicU32,
        page_size: &i32,
    ) -> u64 {
        let ctx = ptr::from_mut(context).cast::<u8>();
        invocations.fetch_add(1, Relaxed);
        out(ctx.cast(), page_size);
        bounded(0, 0, 1)
    }

    holds!(
        get_retval,
        set_eunatch,
        set_eisconn,
        legacy_eperm,
        => [LinuxSafe, XDP]
    );
};

/// `progs/cgroup_getset_retval_hooks.c:9`, the 23 programs
/// `BPF_RETVAL_HOOK` spells from `cgroup_getset_retval_hooks.h`, each in its
/// section (`?cgroup_skb/ingress` to `?cgroup/sock_release`) calling
/// `bpf_set_retval(bpf_get_retval())` and returning 1.
/// `prog_tests/cgroup_getset_retval.c` (`test_exposed_hooks`) loads each
/// program alone through `bpf_program__set_autoload` and states
/// `ASSERT_EQ(err, exposed_hooks[i].expected_err, "expected_err")` on
/// `cgroup_getset_retval_hooks__load(skel)`: 0 for `sock_create`, `dev`,
/// `bind4`, `bind6`, `connect4`, `connect6`, `post_bind4`, `post_bind6`,
/// `sendmsg4`, `sendmsg6`, `sysctl`, `getsockopt`, `setsockopt` and
/// `sock_release`, whose hooks admit both helpers, and `-EINVAL` for
/// `ingress`, `egress`, `sock_ops`, `recvmsg4`, `recvmsg6`, `getpeername4`,
/// `getpeername6`, `getsockname4` and `getsockname6`, whose program types or
/// attach types leave `bpf_get_retval` out (`unknown func
/// bpf_get_retval#186`), the call reading as [`ended`]. Each row spells
/// one program: its name, its exit range and its verdict.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro hooks($(
        $name:ident: $context:ty => $min:literal..=$max:literal, $verdict:ident;
    )+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                bpf_set_retval(i64::from(low32(bpf_get_retval()).cast_signed()).cast_unsigned());
                bounded(1, $min, $max)
            }

            $verdict!($name => [LinuxSafe, XDP]);
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro unknown($($name:ident: $context:ty;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &$context) -> u64 {
                ended()
            }

            breaks!($name => [LinuxSafe, XDP]);
        )+
    }

    hooks! {
        sock_create:
            BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_CREATE>
            => 0..=1, holds;
        dev: BpfCgroupDevCtx<BPF_PROG_TYPE_CGROUP_DEVICE, BPF_CGROUP_DEVICE>
            => 0..=1, holds;
        bind4: BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_BIND> => 0..=3, holds;
        bind6: BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_BIND> => 0..=3, holds;
        connect4: BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_CONNECT> => 0..=1, holds;
        connect6: BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_CONNECT> => 0..=1, holds;
        post_bind4:
            BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET4_POST_BIND>
            => 0..=1, holds;
        post_bind6:
            BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET6_POST_BIND>
            => 0..=1, holds;
        sendmsg4: BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP4_SENDMSG> => 0..=1, holds;
        sendmsg6: BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_SENDMSG> => 0..=1, holds;
        sysctl: BpfSysctl<BPF_PROG_TYPE_CGROUP_SYSCTL, BPF_CGROUP_SYSCTL>
            => 0..=1, holds;
        getsockopt:
            BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT>
            => 0..=1, holds;
        setsockopt:
            BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_SETSOCKOPT>
            => 0..=1, holds;
        sock_release:
            BpfSock<BPF_PROG_TYPE_CGROUP_SOCK, BPF_CGROUP_INET_SOCK_RELEASE>
            => 0..=1, holds;
    }

    unknown! {
        ingress: SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>;
        egress: SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>;
        sock_ops: BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>;
        recvmsg4: BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP4_RECVMSG>;
        recvmsg6: BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_UDP6_RECVMSG>;
        getpeername4: BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_GETPEERNAME>;
        getpeername6: BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_GETPEERNAME>;
        getsockname4: BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET4_GETSOCKNAME>;
        getsockname6: BpfSockAddr<BPF_PROG_TYPE_CGROUP_SOCK_ADDR, BPF_CGROUP_INET6_GETSOCKNAME>;
    }
};

/// `progs/tcp_rtt.c:24`, `_sockops`, over the `BPF_MAP_TYPE_SK_STORAGE` map
/// `socket_storage_map` of the 28-byte `struct tcp_rtt_storage` (`invoked`
/// 0, `dsack_dups` 4, `delivered` 8, `delivered_ce` 12, `icsk_retransmits`
/// 16, `mrtt_us` 20, `srtt` 24): the `sockops` program returns 1 where
/// `ctx->sk` (184) is null or its storage with `BPF_SK_STORAGE_GET_F_CREATE`
/// answers null; for `op` (0) `BPF_SOCK_OPS_TCP_CONNECT_CB` (3) it calls
/// `bpf_sock_ops_cb_flags_set(ctx, BPF_SOCK_OPS_RTT_CB_FLAG)` (8) and
/// returns 1; it returns 1 for an `op` other than `BPF_SOCK_OPS_RTT_CB` (12)
/// and where `bpf_tcp_sock(sk)` answers null; otherwise it adds 1 to
/// `invoked`, copies `dsack_dups` (96), `delivered` (100), `delivered_ce`
/// (104) and `icsk_retransmits` (108) of `struct bpf_tcp_sock` and
/// `ctx->args[0]` (4) and `ctx->args[1]` (8) into the storage, and returns 1.
/// `prog_tests/tcp_rtt.c` states `ASSERT_OK_PTR(skel, "skel_open_load")` on
/// `tcp_rtt__open_and_load()`: the kernel loads the program.
const _: () = {
    static SOCKET_STORAGE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 28, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn _sockops(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            184,
        ));
        let socket_storage_map = &raw const SOCKET_STORAGE_MAP;
        let ctx = ptr::from_ref(context).cast::<u8>();
        let op = low32(load32(ctx, 0)).cast_signed();
        'exit: {
            if sk.is_null() {
                break 'exit;
            }
            let storage = bpf_sk_storage_get(
                socket_storage_map,
                sk.cast(),
                ptr::null_mut(),
                1,
            );
            if storage.is_null() {
                break 'exit;
            }
            if op == 3 {
                bpf_sock_ops_cb_flags_set(ctx, 8);
                break 'exit;
            }
            if op != 12 {
                break 'exit;
            }
            let tcp_sk = bpf_tcp_sock(sk.cast());
            if tcp_sk.is_null() {
                break 'exit;
            }
            store32(
                storage,
                0,
                u64::from(low32(load32(storage, 0)).wrapping_add(1)),
            );
            store32(storage, 4, load32(tcp_sk.cast(), 96));
            store32(storage, 8, load32(tcp_sk.cast(), 100));
            store32(storage, 12, load32(tcp_sk.cast(), 104));
            store32(storage, 16, load32(tcp_sk.cast(), 108));
            store32(storage, 20, load32(ctx, 4));
            store32(storage, 24, load32(ctx, 8));
        }
        bounded(1, 0, 1)
    }

    pending!(_sockops => [LinuxSafe, XDP]);
};

/// `progs/test_tcpnotify_kern.c:28`, `bpf_testcb`, over the array map
/// `global_map` (4 entries of the 8-byte `struct tcpnotify_globals`:
/// `total_retrans` 0, `ncalls` 4) and the perf event array
/// `perf_event_map`: the `sockops` program stores -1 into `skops->reply`
/// (4) and returns 0 where `bpf_ntohl(skops->remote_port)` (64) differs
/// from `TESTPORT` (12877); otherwise `rv` takes 1 for the `op`
/// `BPF_SOCK_OPS_TIMEOUT_INIT` (1), `RWND_INIT` (2), `NEEDS_ECN` (6),
/// `BASE_RTT` (7) and `RTO_CB` (8); 1 after
/// `bpf_sock_ops_cb_flags_set(skops, BPF_SOCK_OPS_RETRANS_CB_FLAG |
/// BPF_SOCK_OPS_RTO_CB_FLAG)` (2 | 1) for `TCP_CONNECT_CB` (3),
/// `TCP_LISTEN_CB` (11), `ACTIVE_ESTABLISHED_CB` (4) and
/// `PASSIVE_ESTABLISHED_CB` (5); for `RETRANS_CB` (9) 1, and where the
/// lookup of the key 0 answers non-null it copies the value into the local
/// `g`, stores `skops->total_retrans` (136) into `g.total_retrans`, adds 1
/// to `g.ncalls`, writes `g` back with `BPF_ANY` and outputs the 4-byte
/// `struct tcp_notifier msg` `{0xde, 0xad, 0xbe, 0xef}` through
/// `bpf_perf_event_output(skops, &perf_event_map, BPF_F_CURRENT_CPU, &msg,
/// sizeof(msg))` (`0xffffffff`); and -1 for any other `op`; it stores `rv`
/// into `skops->reply` and returns 1. `test_tcpnotify_user.c` prints
/// `FAILED: load_bpf_file failed` where `bpf_prog_test_load` fails: the
/// kernel loads the program.
const _: () = {
    static GLOBAL_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 4, 0);
    static PERF_EVENT_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 0, 0);

    #[inline(never)]
    fn bpf_testcb(
        context: &mut BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u64 {
        let global_map = &raw const GLOBAL_MAP;
        let perf_event_map = &raw const PERF_EVENT_MAP;
        let skops = ptr::from_mut(context).cast::<u8>();
        let op = low32(load32(skops, 0)).cast_signed();
        if low32(load32(skops, 64)).swap_bytes() != 12877 {
            store32(skops, 4, u64::from((-1_i32).cast_unsigned()));
            return bounded(0, 0, 1);
        }
        let rv: i32 = match op {
            1 | 2 | 6 | 7 | 8 => 1,
            3 | 11 | 4 | 5 => {
                bpf_sock_ops_cb_flags_set(
                    skops,
                    i64::from(2 | 1).cast_unsigned(),
                );
                1
            }
            9 => {
                let key: u32 = 0;
                let msg: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
                'retrans: {
                    let gp = bpf_map_lookup_elem(
                        global_map,
                        ptr::from_ref(&key).cast(),
                    );
                    if gp.is_null() {
                        break 'retrans;
                    }
                    let mut g = [0_u8; 8];
                    let pointer = g.as_mut_ptr();
                    store64(pointer, 0, load64(gp, 0));
                    store32(pointer, 0, load32(skops, 136));
                    store32(
                        pointer,
                        4,
                        u64::from(low32(load32(pointer, 4)).wrapping_add(1)),
                    );
                    bpf_map_update_elem(
                        global_map,
                        ptr::from_ref(&key).cast(),
                        g.as_ptr(),
                        0,
                    );
                    bpf_perf_event_output(
                        skops,
                        perf_event_map,
                        0xffffffff,
                        msg.as_ptr(),
                        4,
                    );
                }
                1
            }
            _ => -1,
        };
        store32(skops, 4, u64::from(rv.cast_unsigned()));
        bounded(1, 0, 1)
    }

    holds!(bpf_testcb => [LinuxSafe, XDP]);
};

/// `progs/netcnt_prog.c:26`, `bpf_nextcnt`, over the cgroup storage maps
/// `netcnt` (`union net_cnt`: `packets` 0, `bytes` 8, 64767 bytes,
/// `BPF_LOCAL_STORAGE_MAX_VALUE_SIZE`) and `percpu_netcnt` (`union
/// percpu_net_cnt`: `packets` 0, `bytes` 8, `prev_ts` 16, `prev_packets` 24,
/// `prev_bytes` 32, 32768 bytes): the `cgroup/skb` program takes both
/// values through `bpf_get_local_storage(map, 0)`, adds 1 to the per-CPU
/// `packets` and `skb->len` to its `bytes`, and where the per-CPU `packets`
/// passes `MAX_PERCPU_PACKETS` (32) adds both counters into `cnt` with
/// `__sync_fetch_and_add` and zeroes them; it takes `ts =
/// bpf_ktime_get_ns()` and `dt = (ts - prev_ts) * MAX_BPS / NS_PER_SEC`
/// (`3 * 1024 * 1024`, 1000000000), sets `ret` to whether `cnt->bytes +
/// bytes - prev_bytes` lies below `dt`, refreshes `prev_ts`,
/// `prev_packets` and `prev_bytes` where `dt` passes `REFRESH_TIME_NS`
/// (100000000), and returns `!!ret`. `prog_tests/netcnt.c` states
/// `ASSERT_OK_PTR(skel, "netcnt_prog__open_and_load")`: the kernel loads the
/// program.
const _: () = {
    static NETCNT: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGROUP_STORAGE, 16, 64768, 0, 0);
    static PERCPU_NETCNT: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE, 16, 32768, 0, 0);

    #[inline(never)]
    fn bpf_nextcnt(context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>, ts: u64) -> u64 {
        let netcnt = &raw const NETCNT;
        let percpu_netcnt = &raw const PERCPU_NETCNT;
        let skb = ptr::from_ref(context).cast::<u8>();
        let cnt = bpf_get_local_storage(netcnt, 0);
        let percpu_cnt = bpf_get_local_storage(percpu_netcnt, 0);
        store64(percpu_cnt, 0, load64(percpu_cnt, 0).wrapping_add(1));
        store64(
            percpu_cnt,
            8,
            load64(percpu_cnt, 8).wrapping_add(load32(skb, 0)),
        );
        if load64(percpu_cnt, 0) > 32 {
            // SAFETY: the atomic adds to the 8 bytes of `packets` and
            // `bytes` of the cgroup storage value.
            unsafe { AtomicU64::from_ptr(cnt.cast()) }
                .fetch_add(load64(percpu_cnt, 0), Relaxed);
            store64(percpu_cnt, 0, 0);
            // SAFETY: as above, at `bytes`.
            unsafe { AtomicU64::from_ptr(cnt.wrapping_add(8).cast()) }
                .fetch_add(load64(percpu_cnt, 8), Relaxed);
            store64(percpu_cnt, 8, 0);
        }
        let mut dt = ts.wrapping_sub(load64(percpu_cnt, 16));
        dt = dt.wrapping_mul(3 * 1024 * 1024);
        dt = div64(dt, 1000000000);
        let ret = load64(cnt, 8)
            .wrapping_add(load64(percpu_cnt, 8))
            .wrapping_sub(load64(percpu_cnt, 32))
            < dt;
        if dt > 100000000 {
            store64(percpu_cnt, 16, ts);
            store64(percpu_cnt, 24, load64(cnt, 0));
            store64(percpu_cnt, 32, load64(cnt, 8));
        }
        bounded(u64::from(ret), 0, 1)
    }

    holds!(bpf_nextcnt => [LinuxSafe, XDP]);
};

/// `progs/sock_ops_get_sk.c:28`, `:58` and `:87`,
/// `sock_ops_get_sk_same_reg`, `sock_ops_get_field_same_reg` and
/// `sock_ops_get_sk_diff_reg`: each `sockops` program loads `is_fullsock`
/// (72) and then `sk` (184, 8 bytes) or `snd_cwnd` (76, 4 bytes) of `struct
/// bpf_sock_ops`, and where `is_fullsock` reads 0 stores 1 into the `.bss`
/// global `null_seen` (`field_null_seen`, `diff_reg_null_seen`) where the
/// second load answers 0 and into `bug_detected` (`field_bug_detected`,
/// `diff_reg_bug_detected`) otherwise; each returns 1.
/// `prog_tests/sock_ops_get_sk.c` states `ASSERT_OK_PTR(skel,
/// "skel_open_load")` on `sock_ops_get_sk__open_and_load()`: the kernel
/// loads the three programs.
const _: () = {
    #[inline(never)]
    fn sock_ops_get_sk_same_reg(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        bug_detected: &mut i32,
        null_seen: &mut i32,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            184,
        ));
        let r7 = load32(ptr::from_ref(context).cast::<u8>(), 72);
        if r7 == 0 {
            if sk.is_null() {
                *null_seen = 1;
            } else {
                *bug_detected = 1;
            }
        }
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn sock_ops_get_field_same_reg(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        field_bug_detected: &mut i32,
        field_null_seen: &mut i32,
    ) -> u64 {
        let r7 = load32(ptr::from_ref(context).cast::<u8>(), 72);
        let r1 = load32(ptr::from_ref(context).cast::<u8>(), 76);
        if r7 == 0 {
            if r1 == 0 {
                *field_null_seen = 1;
            } else {
                *field_bug_detected = 1;
            }
        }
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn sock_ops_get_sk_diff_reg(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        diff_reg_bug_detected: &mut i32,
        diff_reg_null_seen: &mut i32,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            184,
        ));
        let r6 = load32(ptr::from_ref(context).cast::<u8>(), 72);
        if r6 == 0 {
            if sk.is_null() {
                *diff_reg_null_seen = 1;
            } else {
                *diff_reg_bug_detected = 1;
            }
        }
        bounded(1, 0, 1)
    }

    holds!(sock_ops_get_field_same_reg => [LinuxSafe, XDP]);
    pending!(
        sock_ops_get_sk_same_reg,
        sock_ops_get_sk_diff_reg,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_tcpbpf_kern.c:39`, `bpf_testcb` and the `__always_inline`
/// `get_tp_window_clamp`, over the `.bss` global `struct tcpbpf_globals
/// global` (`event_map` 0, `total_retrans` 4, `data_segs_in` 8,
/// `data_segs_out` 12, `bad_cb_test_rv` 16, `good_cb_test_rv` 20,
/// `bytes_received` 24, `bytes_acked` 32, `num_listen` 40,
/// `num_close_events` 44, `tcp_save_syn` 48, `tcp_saved_syn` 52,
/// `window_clamp_client` 56, `window_clamp_server` 60): the `sockops`
/// program loads `rtt_min` (96) through one register twice, loads and
/// stores back `sk_txhash` (164), and loads `sk` (184) with the `family`
/// (4) of a non-null socket three times; it sets bit `op` (0) of
/// `event_map`; for `BPF_SOCK_OPS_TCP_CONNECT_CB` (3) it sets
/// `TCP_WINDOW_CLAMP` (`SOL_TCP` 6, 10) to the local 9216 and stores
/// `get_tp_window_clamp(skops)` (the `window_clamp` of `struct tcp_sock`,
/// 1740 in the x86-64 kernel BTF, of `bpf_skc_to_tcp_sock(skops->sk)`, -1
/// for a null socket or cast) into `window_clamp_client`; for
/// `ACTIVE_ESTABLISHED_CB` (4) it stores the answers of
/// `bpf_sock_ops_cb_flags_set` with `0x80` and with
/// `BPF_SOCK_OPS_STATE_CB_FLAG` (4); for `PASSIVE_ESTABLISHED_CB` (5) it
/// stores `0x12345f` into `sk_txhash`, sets `IPV6_TCLASS` (`SOL_IPV6` 41,
/// 67) to `0xff`, and for `family` (20) `AF_INET6` reads `TCP_SAVED_SYN`
/// (28) into the 60-byte local `header` (`sizeof(struct ipv6hdr) +
/// sizeof(struct tcphdr)`), storing the `syn` bit (bit 9 of the 2 bytes at
/// 12 of the `struct tcphdr` at 40) into `tcp_saved_syn` where the read
/// answers 0; then sets `TCP_WINDOW_CLAMP` and stores
/// `get_tp_window_clamp` into `window_clamp_server`; for `STATE_CB` (10)
/// with `args[1]` (8) `BPF_TCP_CLOSE` (7) it adds 1 to `num_listen` for
/// `args[0]` (4) `BPF_TCP_LISTEN` (10) and otherwise copies
/// `total_retrans` (136), `data_segs_in` (144), `data_segs_out` (152),
/// `bytes_received` (168) and `bytes_acked` (176), adding 1 to
/// `num_close_events`; for `TCP_LISTEN_CB` (11) it sets
/// `BPF_SOCK_OPS_STATE_CB_FLAG` and stores the answer of setting
/// `TCP_SAVE_SYN` (27) to 1 into `tcp_save_syn`; `rv` holds -1 for any
/// other `op`; it stores `rv` into `reply` (4) and returns 1.
/// `prog_tests/tcpbpf_user.c` states `ASSERT_OK_PTR(skel, "open and load
/// skel")` on `test_tcpbpf_kern__open_and_load()`: the kernel loads the
/// program.
const _: () = {
    #[inline(always)]
    fn get_tp_window_clamp(sk: *const Socket) -> i32 {
        if sk.is_null() {
            return -1;
        }
        let tp = bpf_skc_to_tcp_sock(sk.cast());
        if tp.is_null() {
            return -1;
        }
        let mut window_clamp = 0_u32;
        bpf_probe_read_kernel(
            (&raw mut window_clamp).cast(),
            4,
            tp.wrapping_add(1740),
        );
        window_clamp.cast_signed()
    }

    #[inline(always)]
    fn int(value: i64) -> i32 {
        low32(value.cast_unsigned()).cast_signed()
    }

    #[inline(never)]
    fn bpf_testcb(
        context: &mut BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        global: &mut [u8; 64],
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            184,
        ));
        let skops = ptr::from_mut(context).cast::<u8>();
        let g = global.as_mut_ptr();
        let window_clamp = 9216_i32;
        let save_syn = 1_i32;
        let _reuse = load32(skops, 96);
        let _op = load32(skops, 96);
        let r8 = load32(skops, 164);
        store32(skops, 164, r8);
        for _ in 0..3 {
            if !sk.is_null() {
                let _family = load32(sk.cast(), 4);
            }
        }
        let op = low32(load32(skops, 0)).cast_signed();
        store32(
            g,
            0,
            load32(g, 0) | u64::from(1_u32.wrapping_shl(op.cast_unsigned())),
        );
        let rv: i32 = match op {
            3 => {
                let rv = int(bpf_setsockopt(
                    skops,
                    6,
                    10,
                    (&raw const window_clamp).cast(),
                    4,
                )
                .cast_signed());
                store32(
                    g,
                    56,
                    u64::from(get_tp_window_clamp(sk.cast()).cast_unsigned()),
                );
                rv
            }
            4 => {
                store32(g, 16, bpf_sock_ops_cb_flags_set(skops, 0x80));
                store32(g, 20, bpf_sock_ops_cb_flags_set(skops, 4));
                -1
            }
            5 => {
                store32(skops, 164, 0x12345f);
                let v: i32 = 0xff;
                let _rv = int(bpf_setsockopt(
                    skops,
                    41,
                    67,
                    (&raw const v).cast(),
                    4,
                )
                .cast_signed());
                if load32(skops, 20) == 10 {
                    let mut header = [0_u8; 60];
                    let v = int(bpf_getsockopt(
                        skops,
                        6,
                        28,
                        header.as_mut_ptr(),
                        60,
                    )
                    .cast_signed());
                    if v == 0 {
                        let thdr = header.as_ptr().wrapping_add(40);
                        let v =
                            i32::from(low16(load16(thdr, 12) >> 9) & 1 != 0);
                        store32(g, 52, u64::from(v.cast_unsigned()));
                    }
                }
                let rv = int(bpf_setsockopt(
                    skops,
                    6,
                    10,
                    (&raw const window_clamp).cast(),
                    4,
                )
                .cast_signed());
                store32(
                    g,
                    60,
                    u64::from(get_tp_window_clamp(sk.cast()).cast_unsigned()),
                );
                rv
            }
            8 | 9 => -1,
            10 => {
                if load32(skops, 8) == 7 {
                    if load32(skops, 4) == 10 {
                        store32(
                            g,
                            40,
                            u64::from(low32(load32(g, 40)).wrapping_add(1)),
                        );
                    } else {
                        store32(g, 4, load32(skops, 136));
                        store32(g, 8, load32(skops, 144));
                        store32(g, 12, load32(skops, 152));
                        store64(g, 24, load64(skops, 168));
                        store64(g, 32, load64(skops, 176));
                    }
                    store32(
                        g,
                        44,
                        u64::from(low32(load32(g, 44)).wrapping_add(1)),
                    );
                }

                -1
            }
            11 => {
                bpf_sock_ops_cb_flags_set(skops, 4);
                let v = int(bpf_setsockopt(
                    skops,
                    6,
                    27,
                    (&raw const save_syn).cast(),
                    4,
                )
                .cast_signed());
                store32(g, 48, u64::from(v.cast_unsigned()));
                -1
            }
            _ => -1,
        };
        store32(skops, 4, u64::from(rv.cast_unsigned()));
        bounded(1, 0, 1)
    }

    pending!(bpf_testcb => [LinuxSafe, XDP]);
};

/// `progs/setget_sockopt.c:360`, `:375` and `:411`, `socket_post_create`,
/// `_getsockopt` and `skops_sockopt`, over the `.rodata` `veth` (16 bytes,
/// `"binddevtest1"`) and `veth_ifindex` the loader writes, the `.bss`
/// counters `nr_listen`, `nr_passive`, `nr_active`, `nr_connect`,
/// `nr_binddev`, `nr_socket_post_create`, `nr_fin_wait1` and
/// `v4mapped_v6_ip_tos_enable`, `_ret`, `_cnt`, `_val`, and the static
/// `.rodata` tables `sol_socket_tests` (11 rows), `sol_tcp_tests` (15),
/// `sol_ip_tests` (3) and `sol_ipv6_tests` (4) of the 24-byte `struct
/// sockopt_test` (`opt`, `new`, `restore`, `expected`, `tcp_expected`,
/// `flip:1`), each closed by a row of `opt` 0. `bpf_test_sockopt(ctx, sk)`
/// keeps `ctx` and `sk` in the 16-byte `struct loop_ctx lc`, reads
/// `sk_family` (16) and `sk_protocol` (532) of `struct sock` (the x86-64
/// kernel BTF; `sk_type` 534, `skc_state` 18), and runs `bpf_loop` over
/// each table its family and protocol select (`ARRAY_SIZE` iterations,
/// answering -1 where `bpf_loop` answers another count): each callback
/// answers 1 for an index at or past the table or a row of `opt` 0, runs
/// the `TCP_CONGESTION` (13) exchange of `not_exist_cc`, `cubic_cc` and
/// `reno_cc` for that row of `sol_tcp_tests`, and otherwise answers
/// `bpf_test_sockopt_flip` (read, set the negation, read back, restore; a
/// `SO_TXREHASH` (74) row of a socket other than TCP answers 0, and an
/// `old` other than 0 and 1 of it reads as 1) or `bpf_test_sockopt_int`
/// (read, set `new`, read back against `tcp_expected` for a stream socket
/// with one and `expected` otherwise, restore `restore` or `old`), each 1
/// at the first failing step. `binddev_test` sets and reads
/// `SO_BINDTODEVICE` (25) and `SO_BINDTOIFINDEX` (62) against `veth`,
/// `""` and `veth_ifindex`; `test_tcp_maxseg` sets `TCP_MAXSEG` (2) to 1314
/// outside `TCP_ESTABLISHED` (1) and otherwise answers -1 where the read
/// fails or passes 1314; `test_tcp_saved_syn` sets `TCP_SAVE_SYN` (27) for
/// `TCP_LISTEN` (10) and otherwise reads `TCP_SAVED_SYN` (28) into 20
/// bytes. `socket_post_create` (`lsm_cgroup`) takes `sock` as the trusted
/// [`kernel::Socket`] of a hook outside `untrusted_lsm_hooks`, returns 1 for
/// a null `sock->sk` (24 of `struct socket`, the `struct sock` pointer
/// `BTF_TYPE_SAFE_TRUSTED_OR_NULL(struct socket)` keeps trusted or null) and
/// adds `!bpf_test_sockopt(sk, sk)` and `!binddev_test(sk)`, each over the
/// [`kernel::Sock`] pointer, to its counters; `_getsockopt` returns 1 unless
/// `ctx->sk` is non-null and the option is
/// `SOL_TCP`/`TCP_BPF_SOCK_OPS_CB_FLAGS` (1008), and where `optval +
/// sizeof(int)` fits stores the `bpf_sock_ops_cb_flags` (2336) of
/// `bpf_core_cast(sk, struct tcp_sock)` into `*optval` and 0 into `retval`;
/// `skops_sockopt` returns 1 for a null `skops->sk` or `bpf_skc_to_tcp_sock`,
/// runs `test_v4mapped_v6_ip_tos` (which for `BPF_SOCK_OPS_TCP_CONNECT_CB` on
/// `AF_INET6` adds 1 to the count and stores the answer of setting `IP_TOS` to
/// `val`) where enabled, and otherwise adds to `nr_listen`, `nr_connect`,
/// `nr_active`, `nr_passive` (setting `TCP_BPF_SOCK_OPS_CB_FLAGS` to
/// `bpf_sock_ops_cb_flags | BPF_SOCK_OPS_STATE_CB_FLAG`) and, for
/// `args[1]` `BPF_TCP_CLOSE_WAIT` (8) of `BPF_SOCK_OPS_STATE_CB`,
/// `nr_fin_wait1` the negated results of its tests; each returns 1.
/// `prog_tests/setget_sockopt.c` states `ASSERT_OK(setget_sockopt__load(skel),
/// "load skel")`: the kernel loads the three programs.
const _: () = {
    #[repr(C)]
    struct SockoptTest {
        opt: i32,
        new: i32,
        restore: i32,
        expected: i32,
        tcp_expected: i32,
        flip: u32,
    }

    const fn t(
        opt: i32,
        new: i32,
        restore: i32,
        expected: i32,
        tcp_expected: i32,
        flip: u32,
    ) -> SockoptTest {
        SockoptTest {
            opt,
            new,
            restore,
            expected,
            tcp_expected,
            flip,
        }
    }

    static NOT_EXIST_CC: [u8; 10] = *b"not_exist\0";
    static CUBIC_CC: [u8; 6] = *b"cubic\0";
    static RENO_CC: [u8; 5] = *b"reno\0";

    static SOL_SOCKET_TESTS: [SockoptTest; 11] = [
        t(2, 0, 0, 0, 0, 1),
        t(7, 8123, 0, 8123 * 2, 0, 0),
        t(8, 8123, 0, 8123 * 2, 0, 0),
        t(9, 0, 0, 0, 0, 1),
        t(12, 0xeb9f, 0, 0xeb9f, 0, 0),
        t(15, 0, 0, 0, 0, 1),
        t(18, 8123, 0, 8123, 0, 0),
        t(36, 0xeb9f, 0, 0xeb9f, 0, 0),
        t(47, 0xeb9f, 0, 0xeb9f, 0, 0),
        t(74, 0, 0, 0, 0, 1),
        t(0, 0, 0, 0, 0, 0),
    ];

    static SOL_TCP_TESTS: [SockoptTest; 15] = [
        t(1, 0, 0, 0, 0, 1),
        t(4, 123, 321, 123, 0, 0),
        t(5, 123, 321, 123, 0, 0),
        t(6, 123, 124, 123, 0, 0),
        t(7, 123, 124, 123, 0, 0),
        t(10, 8123, 8124, 8123, 0, 0),
        t(13, 0, 0, 0, 0, 0),
        t(16, 0, 0, 0, 0, 1),
        t(18, 123400, 0, 123400, 0, 0),
        t(25, 1314, 0, 1314, 0, 0),
        t(1008, 0x7F, 0, 0x7F, 0, 0),
        t(1003, 30000, 0, 30000, 0, 0),
        t(1004, 30000, 0, 30000, 0, 0),
        t(44, 2000, 0, 2000, 0, 0),
        t(0, 0, 0, 0, 0, 0),
    ];

    static SOL_IP_TESTS: [SockoptTest; 3] = [
        t(1, 0xe1, 0, 0xe1, 0xe0, 0),
        t(19, 0, 0, 0, 0, 1),
        t(0, 0, 0, 0, 0, 0),
    ];

    static SOL_IPV6_TESTS: [SockoptTest; 4] = [
        t(67, 0xe1, 0, 0xe1, 0xe0, 0),
        t(70, 0, 0, 0, 0, 1),
        t(75, 0, 0, 0, 0, 1),
        t(0, 0, 0, 0, 0, 0),
    ];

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
    fn int(value: i64) -> i32 {
        low32(value.cast_unsigned()).cast_signed()
    }

    #[inline(always)]
    fn sk_is_tcp(sk: *const u8) -> bool {
        let sk = sk.cast::<kernel::Sock>();
        let family = probe(sk, field!(Sock, __sk_common.skc_family), 2);
        (family == 2 || family == 10)
            && probe(sk, field!(Sock, sk_type), 2) == 1
            && probe(sk, field!(Sock, sk_protocol), 2) == 6
    }

    #[inline(always)]
    fn bpf_test_sockopt_flip<C>(
        ctx: *const C,
        sk: *const u8,
        t: &SockoptTest,
        level: i32,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let mut old = 0_i32;
        let mut tmp = 0_i32;
        let opt = t.opt;
        if opt == 74 && !sk_is_tcp(sk) {
            return 0;
        }
        if bpf_getsockopt(
            ctx,
            i64::from(level).cast_unsigned(),
            i64::from(opt).cast_unsigned(),
            (&raw mut old).cast(),
            4,
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        if level == 1 && opt == 74 && old != 0 && old != 1 {
            old = 1;
        }
        let new = i32::from(old == 0);
        if bpf_setsockopt(
            ctx,
            i64::from(level).cast_unsigned(),
            i64::from(opt).cast_unsigned(),
            (&raw const new).cast(),
            4,
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        if bpf_getsockopt(
            ctx,
            i64::from(level).cast_unsigned(),
            i64::from(opt).cast_unsigned(),
            (&raw mut tmp).cast(),
            4,
        )
        .cast_signed()
            != 0
            || tmp != new
        {
            return 1;
        }
        if bpf_setsockopt(
            ctx,
            i64::from(level).cast_unsigned(),
            i64::from(opt).cast_unsigned(),
            (&raw const old).cast(),
            4,
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        0
    }

    #[inline(always)]
    fn bpf_test_sockopt_int<C>(
        ctx: *const C,
        sk: *const u8,
        t: &SockoptTest,
        level: i32,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let mut old = 0_i32;
        let mut tmp = 0_i32;
        let opt = t.opt;
        let new = t.new;
        let expected =
            if probe(sk.cast::<kernel::Sock>(), field!(Sock, sk_type), 2) == 1
                && t.tcp_expected != 0
            {
                t.tcp_expected
            } else {
                t.expected
            };
        if bpf_getsockopt(
            ctx,
            i64::from(level).cast_unsigned(),
            i64::from(opt).cast_unsigned(),
            (&raw mut old).cast(),
            4,
        )
        .cast_signed()
            != 0
            || old == new
        {
            return 1;
        }
        if bpf_setsockopt(
            ctx,
            i64::from(level).cast_unsigned(),
            i64::from(opt).cast_unsigned(),
            (&raw const new).cast(),
            4,
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        if bpf_getsockopt(
            ctx,
            i64::from(level).cast_unsigned(),
            i64::from(opt).cast_unsigned(),
            (&raw mut tmp).cast(),
            4,
        )
        .cast_signed()
            != 0
            || tmp != expected
        {
            return 1;
        }
        if t.restore != 0 {
            old = t.restore;
        }
        if bpf_setsockopt(
            ctx,
            i64::from(level).cast_unsigned(),
            i64::from(opt).cast_unsigned(),
            (&raw const old).cast(),
            4,
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        0
    }

    #[inline(always)]
    fn loop_ctx<C>(lc: *const u8) -> (*const C, *const u8) {
        (
            ptr::with_exposed_provenance(offset(load64(lc, 0))),
            ptr::with_exposed_provenance(offset(load64(lc, 8))),
        )
    }

    #[inline(always)]
    fn step<C>(
        i: u64,
        lc: *const u8,
        tests: &[SockoptTest],
        level: i32,
    ) -> u64 {
        let i = offset(u64::from(low32(i)));
        if i >= tests.len() {
            return 1;
        }
        let t = &tests[i];
        if t.opt == 0 {
            return 1;
        }
        let (ctx, sk) = loop_ctx::<C>(lc);
        let r = if t.flip != 0 {
            bpf_test_sockopt_flip(ctx, sk, t, level)
        } else {
            bpf_test_sockopt_int(ctx, sk, t, level)
        };
        u64::from(r.cast_unsigned())
    }

    #[inline(never)]
    extern "C" fn bpf_test_socket_sockopt<C>(i: u64, lc: *mut u8) -> i64 {
        bounded(step::<C>(i, lc, &SOL_SOCKET_TESTS, 1), 0, 1).cast_signed()
    }

    #[inline(never)]
    extern "C" fn bpf_test_ip_sockopt<C>(i: u64, lc: *mut u8) -> i64 {
        bounded(step::<C>(i, lc, &SOL_IP_TESTS, 0), 0, 1).cast_signed()
    }

    #[inline(never)]
    extern "C" fn bpf_test_ipv6_sockopt<C>(i: u64, lc: *mut u8) -> i64 {
        bounded(step::<C>(i, lc, &SOL_IPV6_TESTS, 41), 0, 1).cast_signed()
    }

    #[inline(always)]
    fn congestion<C>(ctx: *const C) -> u64 {
        let ctx = ctx.cast::<u8>();
        let mut old_cc = [0_u8; 16];
        let mut tmp_cc = [0_u8; 16];
        if bpf_setsockopt(ctx, 6, 13, NOT_EXIST_CC.as_ptr(), 10).cast_signed()
            == 0
        {
            return 1;
        }
        if bpf_getsockopt(ctx, 6, 13, old_cc.as_mut_ptr(), 16).cast_signed()
            != 0
        {
            return 1;
        }
        let (new_cc, new_cc_len): (*const u8, i32) = if bpf_strncmp(
            old_cc.as_ptr(),
            16,
            CUBIC_CC.as_ptr(),
        )
        .cast_signed()
            == 0
        {
            (RENO_CC.as_ptr(), 5)
        } else {
            (CUBIC_CC.as_ptr(), 6)
        };
        if bpf_setsockopt(
            ctx,
            6,
            13,
            new_cc,
            i64::from(new_cc_len).cast_unsigned(),
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        if bpf_getsockopt(ctx, 6, 13, tmp_cc.as_mut_ptr(), 16).cast_signed()
            != 0
        {
            return 1;
        }
        if bpf_strncmp(tmp_cc.as_ptr(), 16, new_cc).cast_signed() != 0 {
            return 1;
        }
        if bpf_setsockopt(ctx, 6, 13, old_cc.as_ptr(), 16).cast_signed() != 0 {
            return 1;
        }
        0
    }

    #[inline(never)]
    extern "C" fn bpf_test_tcp_sockopt<C>(i: u64, lc: *mut u8) -> i64 {
        let index = offset(u64::from(low32(i)));
        let r0 =
            if index < SOL_TCP_TESTS.len() && SOL_TCP_TESTS[index].opt == 13 {
                congestion(loop_ctx::<C>(lc).0)
            } else {
                step::<C>(i, lc, &SOL_TCP_TESTS, 6)
            };
        bounded(r0, 0, 1).cast_signed()
    }

    #[inline(always)]
    fn bpf_test_sockopt<C>(ctx: *const C, sk: *const u8) -> i32 {
        let mut lc = [address(ctx), address(sk)];
        let family = probe(
            sk.cast::<kernel::Sock>(),
            field!(Sock, __sk_common.skc_family),
            2,
        );
        let proto =
            probe(sk.cast::<kernel::Sock>(), field!(Sock, sk_protocol), 2);
        let lc = lc.as_mut_ptr().cast::<u8>();
        if bpf_loop(11, bpf_test_socket_sockopt::<C>, lc, 0).cast_signed() != 11
        {
            return -1;
        }
        if proto == 6
            && bpf_loop(15, bpf_test_tcp_sockopt::<C>, lc, 0).cast_signed()
                != 15
        {
            return -1;
        }
        if family == 2 {
            if bpf_loop(3, bpf_test_ip_sockopt::<C>, lc, 0).cast_signed() != 3 {
                return -1;
            }
        } else if bpf_loop(4, bpf_test_ipv6_sockopt::<C>, lc, 0).cast_signed()
            != 4
        {
            return -1;
        }
        0
    }

    #[inline(always)]
    fn binddev_test(
        ctx: *const kernel::Sock,
        veth: &[u8; 16],
        veth_ifindex: &i32,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let empty_ifname = [0_u8; 1];
        let mut ifindex = 0_i32;
        let zero = 0_i32;
        let ifindex_ptr = (&raw mut ifindex).cast::<u8>();
        if bpf_setsockopt(ctx, 1, 25, veth.as_ptr(), 16).cast_signed() != 0 {
            return -1;
        }
        if bpf_getsockopt(ctx, 1, 62, ifindex_ptr, 4).cast_signed() != 0
            || ifindex != *veth_ifindex
        {
            return -1;
        }
        if bpf_setsockopt(ctx, 1, 25, empty_ifname.as_ptr(), 1).cast_signed()
            != 0
        {
            return -1;
        }
        if bpf_getsockopt(ctx, 1, 62, ifindex_ptr, 4).cast_signed() != 0
            || ifindex != 0
        {
            return -1;
        }
        if bpf_setsockopt(ctx, 1, 62, ptr::from_ref(veth_ifindex).cast(), 4)
            .cast_signed()
            != 0
        {
            return -1;
        }
        if bpf_getsockopt(ctx, 1, 62, ifindex_ptr, 4).cast_signed() != 0
            || ifindex != *veth_ifindex
        {
            return -1;
        }
        if bpf_setsockopt(ctx, 1, 62, (&raw const zero).cast(), 4).cast_signed()
            != 0
        {
            return -1;
        }
        if bpf_getsockopt(ctx, 1, 62, ifindex_ptr, 4).cast_signed() != 0
            || ifindex != 0
        {
            return -1;
        }
        0
    }

    #[inline(always)]
    fn test_tcp_maxseg(
        ctx: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        sk: *const u8,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let val = 1314_i32;
        let mut tmp = 0_i32;
        if probe(
            sk.cast::<kernel::Sock>(),
            field!(Sock, __sk_common.skc_state),
            1,
        ) != 1
        {
            return int(bpf_setsockopt(ctx, 6, 2, (&raw const val).cast(), 4)
                .cast_signed());
        }
        if bpf_getsockopt(ctx, 6, 2, (&raw mut tmp).cast(), 4).cast_signed()
            != 0
            || tmp > val
        {
            return -1;
        }
        0
    }

    #[inline(always)]
    fn test_tcp_saved_syn(
        ctx: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        sk: *const u8,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let mut saved_syn = [0_u8; 20];
        let one = 1_i32;
        if probe(
            sk.cast::<kernel::Sock>(),
            field!(Sock, __sk_common.skc_state),
            1,
        ) == 10
        {
            return int(bpf_setsockopt(ctx, 6, 27, (&raw const one).cast(), 4)
                .cast_signed());
        }
        int(bpf_getsockopt(ctx, 6, 28, saved_syn.as_mut_ptr(), 20)
            .cast_signed())
    }

    #[inline(never)]
    fn socket_post_create(
        context: &BpfRawTracepointArgs<6, BPF_PROG_TYPE_LSM, BPF_LSM_CGROUP>,
        nr_socket_post_create: &mut i32,
        nr_binddev: &mut i32,
        veth: &[u8; 16],
        veth_ifindex: &i32,
    ) -> u64 {
        let sock = trusted_argument::<kernel::Socket>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let sk = kernel_pointer::<kernel::Sock>(sock.sk);
        if sk.is_null() {
            return bounded(1, 0, 1);
        }
        *nr_socket_post_create = nr_socket_post_create
            .wrapping_add(i32::from(bpf_test_sockopt(sk, sk.cast()) == 0));
        *nr_binddev = nr_binddev
            .wrapping_add(i32::from(binddev_test(sk, veth, veth_ifindex) == 0));
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn _getsockopt(
        context: &mut BpfSockopt<
            BPF_PROG_TYPE_CGROUP_SOCKOPT,
            BPF_CGROUP_GETSOCKOPT,
        >,
        optval: &mut [u8],
        tcp_sock_id: u32,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ))
        .cast::<u8>();
        let ctx = ptr::from_mut(context).cast::<u8>();
        let range = optval.as_mut_ptr_range();
        if sk.is_null()
            || low32(load32(ctx, 24)) != 6
            || low32(load32(ctx, 28)) != 1008
        {
            return bounded(1, 0, 1);
        }
        let tp = bpf_rdonly_cast(sk, u64::from(tcp_sock_id));
        if range.start.wrapping_add(4) <= range.end {
            store32(
                range.start,
                0,
                probe(
                    tp.cast::<kernel::TcpSock>(),
                    field!(TcpSock, bpf_sock_ops_cb_flags),
                    1,
                ),
            );
            store32(ctx, 36, 0);
        }
        bounded(1, 0, 1)
    }

    #[inline(always)]
    fn test_v4mapped_v6_ip_tos(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        v4mapped_v6_ip_tos: &mut [i32; 4],
    ) {
        let skops = skops.cast::<u8>();
        let [enable, ret, cnt, val] = v4mapped_v6_ip_tos;
        let tos = *val;
        if *enable == 0 || load32(skops, 0) != 3 {
            return;
        }
        if load32(skops, 20) != 10 {
            return;
        }
        *cnt = cnt.wrapping_add(1);
        *ret = int(bpf_setsockopt(skops, 0, 1, (&raw const tos).cast(), 4)
            .cast_signed());
    }

    #[inline(never)]
    fn skops_sockopt(
        context: &mut BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        bpf_sk: *const u8,
        counters: [&mut i32; 5],
        v4mapped_v6_ip_tos: &mut [i32; 4],
    ) -> u64 {
        let [nr_listen, nr_passive, nr_active, nr_connect, nr_fin_wait1] =
            counters;
        let skops = ptr::from_mut(context).cast::<u8>();
        if bpf_sk.is_null() {
            return bounded(1, 0, 1);
        }
        let sk = bpf_skc_to_tcp_sock(bpf_sk.cast());
        if sk.is_null() {
            return bounded(1, 0, 1);
        }
        if v4mapped_v6_ip_tos[0] != 0 {
            test_v4mapped_v6_ip_tos(skops.cast(), v4mapped_v6_ip_tos);
            return bounded(1, 0, 1);
        }
        match load32(skops, 0) {
            11 => {
                let failed = bpf_test_sockopt(ptr::from_ref(context), sk) != 0
                    || test_tcp_maxseg(skops.cast(), sk) != 0
                    || test_tcp_saved_syn(skops.cast(), sk) != 0;
                *nr_listen = nr_listen.wrapping_add(i32::from(!failed));
            }
            3 => {
                let failed = bpf_test_sockopt(ptr::from_ref(context), sk) != 0
                    || test_tcp_maxseg(skops.cast(), sk) != 0;
                *nr_connect = nr_connect.wrapping_add(i32::from(!failed));
            }
            4 => {
                let failed = bpf_test_sockopt(ptr::from_ref(context), sk) != 0
                    || test_tcp_maxseg(skops.cast(), sk) != 0;
                *nr_active = nr_active.wrapping_add(i32::from(!failed));
            }
            5 => {
                let failed = bpf_test_sockopt(ptr::from_ref(context), sk) != 0
                    || test_tcp_maxseg(skops.cast(), sk) != 0
                    || test_tcp_saved_syn(skops.cast(), sk) != 0;
                *nr_passive = nr_passive.wrapping_add(i32::from(!failed));
                let flags = low32(load32(skops, 84) | 4).cast_signed();
                bpf_setsockopt(skops, 6, 1008, (&raw const flags).cast(), 4);
            }
            10 => {
                if load32(skops, 8) == 8 {
                    let failed =
                        bpf_test_sockopt(ptr::from_ref(context), sk) != 0;
                    *nr_fin_wait1 =
                        nr_fin_wait1.wrapping_add(i32::from(!failed));
                }
            }
            _ => {}
        }
        bounded(1, 0, 1)
    }

    pending!(
        socket_post_create,
        _getsockopt,
        skops_sockopt,
        => [LinuxSafe, XDP]
    );
};

/// `progs/kprobe_write_ctx.c:8` to `:41` on x86-64, programs whose context
/// is `struct pt_regs` (168 bytes: `di` at 112, `ax` at 80):
/// `kprobe_write_ctx` (`kprobe`) and `kprobe_multi_write_ctx`
/// (`kprobe.multi`) write 0 into `ctx->ax`; `kprobe_dummy` (`?kprobe`) and
/// `fentry` (`?fentry/bpf_fentry_test1`) return 0; `freplace_kprobe`
/// (`?freplace`, attached to `kprobe_write_ctx`) writes 0 into `regs->di`.
/// `prog_tests/attach_probe.c` states `ASSERT_OK_PTR(skel,
/// "kprobe_write_ctx__open_and_load")`, `ASSERT_OK(err,
/// "kprobe_write_ctx__load kprobe")` and `ASSERT_OK(err,
/// "kprobe_write_ctx__load ext")`: the kernel loads the five programs, the
/// write into the context standing for the attach it ends later.
const _: () = {
    #[inline(never)]
    fn kprobe_write_ctx(ctx: &mut PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        store64(ptr::from_mut(ctx).cast::<u8>(), 80, 0);
        0
    }

    #[inline(never)]
    fn kprobe_multi_write_ctx(
        ctx: &mut PtRegs<BPF_PROG_TYPE_KPROBE, BPF_TRACE_KPROBE_MULTI>,
    ) -> u64 {
        store64(ptr::from_mut(ctx).cast::<u8>(), 80, 0);
        0
    }

    #[inline(never)]
    fn kprobe_dummy(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        _regs: *const u8,
    ) -> u64 {
        0
    }

    #[inline(never)]
    fn freplace_kprobe(regs: &mut PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        store64(ptr::from_mut(regs).cast::<u8>(), 112, 0);
        0
    }

    #[inline(never)]
    fn fentry(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
    ) -> u64 {
        0
    }

    holds!(
        kprobe_write_ctx,
        kprobe_multi_write_ctx,
        kprobe_dummy,
        freplace_kprobe,
        fentry,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_lirc_mode2_kern.c:9` to `:24`, `bpf_decoder`
/// (`lirc_mode2`, [`LircMode2`] of `BPF_PROG_TYPE_LIRC_MODE2` and the
/// `BPF_LIRC_MODE2` libbpf sets from the section): for a sample (the 4-byte
/// context) whose `LIRC_IS_PULSE` holds (`(val & 0xFF000000) ==
/// 0x01000000`), the duration `LIRC_VALUE(*sample)` (`val & 0x00FFFFFF`)
/// reports a key
/// (`bpf_rc_keydown(sample, 0x40, duration & 0xffff, 0)`) where bit
/// `0x1000` stands set and a pointer movement (`bpf_rc_pointer_rel(sample,
/// (duration >> 8) & 0xff, duration & 0xff)`) where bit `0x2000` stands
/// set. `test_lirc_mode2_user.c` states `printf("Failed to load bpf
/// program\n")` past a failing `bpf_prog_test_load(...,
/// BPF_PROG_TYPE_LIRC_MODE2, ...)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn bpf_decoder(
        sample: &LircMode2<BPF_PROG_TYPE_LIRC_MODE2, BPF_LIRC_MODE2>,
    ) -> u64 {
        let sample = ptr::from_ref(sample).cast::<u8>();
        let val = low32(load32(sample, 0));
        if val & 0xFF000000 == 0x01000000 {
            let duration = val & 0x00FFFFFF;
            if duration & 0x1000 != 0 {
                bpf_rc_keydown(sample, 0x40, u64::from(duration & 0xffff), 0);
            }
            if duration & 0x2000 != 0 {
                bpf_rc_pointer_rel(
                    sample,
                    i64::from(((duration >> 8) & 0xff).cast_signed())
                        .cast_unsigned(),
                    i64::from((duration & 0xff).cast_signed()).cast_unsigned(),
                );
            }
        }
        0
    }

    pending!(bpf_decoder => [LinuxSafe, XDP]);
};

/// `progs/dev_cgroup.c:10` to `:59`, `bpf_prog1` (`cgroup/dev`) without
/// `DEBUG`: the context `struct bpf_cgroup_dev_ctx` (12 bytes:
/// `access_type` 0, `major` 4, `minor` 8); `type` keeps the low 16 bits of
/// `access_type`, the program returns 0 unless `major` reads 1 and `type`
/// reads `BPF_DEVCG_DEV_CHAR` (2), and then 1 for `minor` 3 or 9 and 0
/// otherwise. `prog_tests/cgroup_dev.c` states `ASSERT_OK_PTR(skel, "load
/// program")` on `dev_cgroup__open_and_load`: the kernel loads the
/// program, each exit inside `[0, 1]`.
const _: () = {
    #[inline(never)]
    fn bpf_prog1(
        ctx: &BpfCgroupDevCtx<BPF_PROG_TYPE_CGROUP_DEVICE, BPF_CGROUP_DEVICE>,
    ) -> u64 {
        let r#type =
            low16(load32(ptr::from_ref(ctx).cast::<u8>(), 0)).cast_signed();
        if load32(ptr::from_ref(ctx).cast::<u8>(), 4) != 1 || r#type != 2 {
            return bounded(0, 0, 1);
        }
        match load32(ptr::from_ref(ctx).cast::<u8>(), 8) {
            3 | 9 => bounded(1, 0, 1),
            _ => bounded(0, 0, 1),
        }
    }

    holds!(bpf_prog1 => [LinuxSafe, XDP]);
};

/// `progs/cgroup_ancestor.c:12` to `:40`, `log_cgroup_id` (`tc`): it
/// returns `TC_ACT_OK` (0) for a null `skb->sk`, casts the socket with
/// `bpf_core_cast(sk, struct sock)` (the kernel BTF id of `struct sock`
/// the loader writes, `sock_id`), and where `sk_protocol` (532 of `struct
/// sock`, 2 bytes) reads `IPPROTO_UDP` (17) and `sk_dport` (12, 2 bytes)
/// equals the global `dport`, stores `bpf_skb_ancestor_cgroup_id(skb,
/// level)` for the levels 0 to 3 into `cgroup_ids`.
/// `prog_tests/cgroup_ancestor.c` states `ASSERT_OK_PTR(t.skel, "open and
/// load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn log_cgroup_id(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        sock_id: u32,
        cgroup_ids: &mut [u64; 4],
        dport: &u16,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let sk = kernel_pointer::<SockCommon>(load64(skb, 168));
        if sk.is_null() {
            return 0;
        }
        let sk = bpf_rdonly_cast(sk.cast(), u64::from(sock_id));
        let mut sk_protocol: u16 = 0;
        bpf_probe_read_kernel(
            (&raw mut sk_protocol).cast(),
            2,
            sk.wrapping_add(field!(Sock, sk_protocol)),
        );
        let mut sk_dport: u16 = 0;
        bpf_probe_read_kernel(
            (&raw mut sk_dport).cast(),
            2,
            sk.wrapping_add(12),
        );
        if sk_protocol == 17 && sk_dport == *dport {
            cgroup_ids[0] = bpf_skb_ancestor_cgroup_id(skb, 0);
            cgroup_ids[1] = bpf_skb_ancestor_cgroup_id(skb, 1);
            cgroup_ids[2] = bpf_skb_ancestor_cgroup_id(skb, 2);
            cgroup_ids[3] = bpf_skb_ancestor_cgroup_id(skb, 3);
        }
        0
    }

    pending!(log_cgroup_id => [LinuxSafe, XDP]);
};

/// `progs/cgroup_mprog.c:7` to `:30`, `getsockopt_1` to `getsockopt_4`
/// (`cgroup/getsockopt`), each returning 1. `prog_tests/cgroup_mprog_opts.c`
/// states `ASSERT_OK_PTR(skel, "skel_load")` on `cgroup_mprog__open_and_load`:
/// the kernel loads the four programs, each exit inside `[0, 1]`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro getsockopt($($name:ident),+) {
        $(
            #[inline(never)]
            fn $name(_ctx: &BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT>) -> u64 {
                bounded(1, 0, 1)
            }
        )+

        holds!($($name,)+ => [LinuxSafe, XDP]);
    }

    getsockopt!(getsockopt_1, getsockopt_2, getsockopt_3, getsockopt_4);
};

/// `progs/cgroup_preorder.c:7` to `:41`, `child`, `child_2`, `parent` and
/// `parent_2` (`cgroup/getsockopt`): each writes its number (1 to 4) into
/// `result[idx++]` of the `.bss` globals `idx` and `result` (4 bytes) where
/// `idx < 4` and returns 1. `prog_tests/cgroup_preorder.c` states
/// `ASSERT_OK_PTR(skel, "cgroup_preorder__open_and_load")`: the kernel loads
/// the four programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro record($($name:ident: $value:literal;)+) {
        $(
            #[inline(never)]
            fn $name(
                _ctx: &BpfSockopt<BPF_PROG_TYPE_CGROUP_SOCKOPT, BPF_CGROUP_GETSOCKOPT>,
                idx: &mut u32,
                result: &mut [u8; 4],
            ) -> u64 {
                if *idx < 4 {
                    let slot = *idx;
                    *idx = slot.wrapping_add(1);
                    result[offset(u64::from(slot))] = $value;
                }
                bounded(1, 0, 1)
            }
        )+

        pending!($($name,)+ => [LinuxSafe, XDP]);
    }

    record!(
        child: 1;
        child_2: 2;
        parent: 3;
        parent_2: 4;
    );
};

/// `progs/prepare.c:7` to `:27`, `program` (`cgroup_skb/egress`) beside a
/// ring buffer and an array map: it writes 0 into the global `err` and
/// returns 0. `prog_tests/prepare.c` states `ASSERT_OK(err,
/// "prepare__load")`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn program(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        _skb: *const u8,
        err: &mut i32,
    ) -> u64 {
        *err = 0;
        bounded(0, 0, 3)
    }

    holds!(program => [LinuxSafe, XDP]);
};

/// `progs/test_cgroup_link.c:6` to `:24`, `egress` and `egress_alt`
/// (`cgroup_skb/egress`): each adds 1 to its global (`calls`, `alt_calls`)
/// with `__sync_fetch_and_add` and returns 1. `prog_tests/cgroup_link.c`
/// states `CHECK(!skel, "skel_open_load", "failed to open/load
/// skeleton\n")`: the kernel loads both programs.
const _: () = {
    use core::sync::atomic::AtomicI32;

    #[inline(never)]
    fn egress(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        _skb: *const u8,
        calls: &mut i32,
    ) -> u64 {
        // SAFETY: the atomic adds to the 4 bytes of the global.
        unsafe { AtomicI32::from_ptr(ptr::from_mut(calls)) }
            .fetch_add(1, Relaxed);
        bounded(1, 0, 3)
    }

    #[inline(never)]
    fn egress_alt(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
        _skb: *const u8,
        alt_calls: &mut i32,
    ) -> u64 {
        // SAFETY: the atomic adds to the 4 bytes of the global.
        unsafe { AtomicI32::from_ptr(ptr::from_mut(alt_calls)) }
            .fetch_add(1, Relaxed);
        bounded(1, 0, 3)
    }

    holds!(egress, egress_alt, => [LinuxSafe, XDP]);
};

/// `progs/test_netfilter_link_attach.c:6` to `:14`, `nf_link_attach_test`
/// (`netfilter`), returning `NF_ACCEPT` (1).
/// `prog_tests/netfilter_link_attach.c` states `ASSERT_OK_PTR(skel,
/// "test_netfilter_link_attach__open_and_load")`: the kernel loads the
/// program, its exit inside `[0, 1]`.
const _: () = {
    #[inline(never)]
    fn nf_link_attach_test(
        _ctx: &BpfNfCtx<BPF_PROG_TYPE_NETFILTER, BPF_NETFILTER>,
    ) -> u64 {
        bounded(1, 0, 1)
    }

    holds!(nf_link_attach_test => [LinuxSafe, XDP]);
};

/// `progs/bpf_syscall_macro.c:9` to `:108` on x86-64, whose syscalls run
/// behind the syscall wrapper (the `__kconfig` `LINUX_HAS_SYSCALL_WRAPPER`
/// reads true): the context `struct pt_regs` (168 bytes) holds in `di` (at
/// 112) the user registers of the syscall, whose arguments 1 to 6 stand in
/// `di`, `si`, `dx`, `r10`, `r8` and `r9` (112, 104, 96, 56, 72, 64), and
/// `cx` (88) holds the fourth argument of a plain call. Each program
/// returns 0 for a process other than the `.rodata` `filter_pid` the loader
/// freezes (`bpf_get_current_pid_tgid() >> 32`). `handle_sys_prctl`
/// (`kprobe/` `sys_prctl`) copies the five arguments and `cx` into its
/// globals with `bpf_probe_read_kernel`, through `PT_REGS_PARM*_SYSCALL` and
/// through their CO-RE forms; `prctl_enter` and `splice_enter`
/// (`ksyscall/prctl`, `ksyscall/splice`) store their five or six arguments,
/// each read with `BPF_CORE_READ` from the user registers. The `.bss`
/// globals read as the fields of one `#[repr(C)]` struct, the section the
/// loader maps. `prog_tests/test_bpf_syscall_macro.c` states `ASSERT_OK(err,
/// "bpf_syscall_macro__load")`: the kernel loads the three programs.
const _: () = {
    const LINUX_HAS_SYSCALL_WRAPPER: bool = true;

    #[repr(C)]
    struct Bss {
        arg1: i32,
        arg2: u64,
        arg3: u64,
        arg4_cx: u64,
        arg4: u64,
        arg5: u64,
        arg1_core: i32,
        arg2_core: u64,
        arg3_core: u64,
        arg4_core_cx: u64,
        arg4_core: u64,
        arg5_core: u64,
        option_syscall: i32,
        arg2_syscall: u64,
        arg3_syscall: u64,
        arg4_syscall: u64,
        arg5_syscall: u64,
        splice_fd_in: u64,
        splice_off_in: u64,
        splice_fd_out: u64,
        splice_off_out: u64,
        splice_len: u64,
        splice_flags: u64,
    }

    #[inline(always)]
    fn core_read<T>(regs: *const T, off: usize) -> u64 {
        let mut value: u64 = 0;
        bpf_probe_read_kernel((&raw mut value).cast(), 8, field_of(regs, off));
        value
    }

    /// The registers `BPF_KSYSCALL` reads the arguments from: behind the
    /// syscall wrapper the user registers `PT_REGS_PARM1(ctx)` holds, a
    /// scalar the kernel reads through probe loads (`BPF_CORE_READ`), and
    /// without the wrapper the context itself, read directly.
    enum SyscallRegs<'a> {
        Wrapper(*const kernel::PtRegs),
        Context(&'a PtRegs<BPF_PROG_TYPE_KPROBE>),
    }

    #[inline(always)]
    fn syscall_regs(ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> SyscallRegs<'_> {
        if LINUX_HAS_SYSCALL_WRAPPER {
            SyscallRegs::Wrapper(kernel_pointer(load64(
                ptr::from_ref(ctx).cast::<u8>(),
                112,
            )))
        } else {
            SyscallRegs::Context(ctx)
        }
    }

    #[inline(always)]
    fn syscall_arg(regs: &SyscallRegs<'_>, off: usize) -> u64 {
        match *regs {
            SyscallRegs::Wrapper(regs) => core_read(regs, off),
            SyscallRegs::Context(ctx) => {
                load64(ptr::from_ref(ctx).cast::<u8>(), off.cast_signed())
            }
        }
    }

    #[inline(never)]
    fn handle_sys_prctl(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        pid_tgid: u64,
        filter_pid: i32,
        bss: &mut Bss,
    ) -> u64 {
        let pid = low32(pid_tgid >> 32).cast_signed();
        let mut tmp: u64 = 0;
        if pid != filter_pid {
            return 0;
        }
        let real_regs = kernel_pointer::<kernel::PtRegs>(load64(
            ptr::from_ref(ctx).cast::<u8>(),
            112,
        ));
        bpf_probe_read_kernel(
            (&raw mut tmp).cast(),
            8,
            field_of(real_regs, field!(PtRegs, di)),
        );
        bss.arg1 = low32(tmp).cast_signed();
        bpf_probe_read_kernel(
            (&raw mut bss.arg2).cast(),
            8,
            field_of(real_regs, field!(PtRegs, si)),
        );
        bpf_probe_read_kernel(
            (&raw mut bss.arg3).cast(),
            8,
            field_of(real_regs, field!(PtRegs, dx)),
        );
        bpf_probe_read_kernel(
            (&raw mut bss.arg4_cx).cast(),
            8,
            field_of(real_regs, field!(PtRegs, cx)),
        );
        bpf_probe_read_kernel(
            (&raw mut bss.arg4).cast(),
            8,
            field_of(real_regs, field!(PtRegs, r10)),
        );
        bpf_probe_read_kernel(
            (&raw mut bss.arg5).cast(),
            8,
            field_of(real_regs, field!(PtRegs, r8)),
        );
        bss.arg1_core =
            low32(core_read(real_regs, field!(PtRegs, di))).cast_signed();
        bss.arg2_core = core_read(real_regs, field!(PtRegs, si));
        bss.arg3_core = core_read(real_regs, field!(PtRegs, dx));
        bss.arg4_core_cx = core_read(real_regs, field!(PtRegs, cx));
        bss.arg4_core = core_read(real_regs, field!(PtRegs, r10));
        bss.arg5_core = core_read(real_regs, field!(PtRegs, r8));
        0
    }

    #[inline(never)]
    fn prctl_enter(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        pid_tgid: u64,
        filter_pid: i32,
        bss: &mut Bss,
    ) -> u64 {
        let regs = syscall_regs(ctx);
        let option =
            low32(syscall_arg(&regs, field!(PtRegs, di))).cast_signed();
        let arg2 = syscall_arg(&regs, field!(PtRegs, si));
        let arg3 = syscall_arg(&regs, field!(PtRegs, dx));
        let arg4 = syscall_arg(&regs, field!(PtRegs, r10));
        let arg5 = syscall_arg(&regs, field!(PtRegs, r8));
        let pid = low32(pid_tgid >> 32).cast_signed();
        if pid != filter_pid {
            return 0;
        }
        bss.option_syscall = option;
        bss.arg2_syscall = arg2;
        bss.arg3_syscall = arg3;
        bss.arg4_syscall = arg4;
        bss.arg5_syscall = arg5;
        0
    }

    #[inline(never)]
    fn splice_enter(
        ctx: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        pid_tgid: u64,
        filter_pid: i32,
        bss: &mut Bss,
    ) -> u64 {
        let regs = syscall_regs(ctx);
        let fd_in = low32(syscall_arg(&regs, field!(PtRegs, di))).cast_signed();
        let off_in = syscall_arg(&regs, field!(PtRegs, si));
        let fd_out =
            low32(syscall_arg(&regs, field!(PtRegs, dx))).cast_signed();
        let off_out = syscall_arg(&regs, field!(PtRegs, r10));
        let len = syscall_arg(&regs, field!(PtRegs, r8));
        let flags = low32(syscall_arg(&regs, 64));
        let pid = low32(pid_tgid >> 32).cast_signed();
        if pid != filter_pid {
            return 0;
        }
        bss.splice_fd_in = i64::from(fd_in).cast_unsigned();
        bss.splice_off_in = off_in;
        bss.splice_fd_out = i64::from(fd_out).cast_unsigned();
        bss.splice_off_out = off_out;
        bss.splice_len = len;
        bss.splice_flags = u64::from(flags);
        0
    }

    pending!(handle_sys_prctl, prctl_enter, splice_enter => [LinuxSafe, XDP]);
};

/// `progs/net_timestamping.c:188` and `:210`, `trace_tcp_sendmsg_locked`
/// (`fentry/tcp_sendmsg_locked`) and `skops_sockopt` (`sockops`), with the
/// `static` `bpf_test_sockopt`, `bpf_test_access_sockopt`,
/// `bpf_test_access_load_hdr_opt`, `bpf_test_access_cb_flags_set`,
/// `bpf_test_access_bpf_calls` and `bpf_test_delay`, over the `.bss`
/// globals `monitored_pid`, `nr_active`, `nr_snd`, `nr_passive`,
/// `nr_sched`, `nr_txsw` and `nr_ack`, the `BPF_MAP_TYPE_SK_STORAGE` map
/// `sk_stg_map` (`struct sk_stg`, `sendmsg_ns` at 0) and the hash map
/// `time_map` (key `struct sk_tskey`: `cookie` 0, `tskey` 8, 16 bytes; value
/// `struct delay_info`: `sendmsg_ns` 0, `sched_delay` 8, `snd_sw_delay` 12,
/// `ack_delay` 16, 24 bytes), and the `static` `delay_tolerance_nsec`
/// (`10000000000`), which the program leaves unwritten and clang folds into
/// the constant. The `fentry` program takes the 3 arguments of
/// `tcp_sendmsg_locked(struct sock *sk, struct msghdr *msg, size_t size)` as
/// its context and reads `sk` at 0. It returns 0 where the pid of
/// `bpf_get_current_pid_tgid() >> 32` differs from `monitored_pid` or the
/// `sk_bpf_cb_flags` of `sk` (`struct sock`, a probe load) holds zero, and
/// otherwise stores `bpf_ktime_get_ns()` into the storage
/// `bpf_sk_storage_get(&sk_stg_map, sk, 0, BPF_SK_STORAGE_GET_F_CREATE)`
/// answers (0 for null) and adds 1 to `nr_snd`. The `sockops` program returns 1
/// for a null `skops->sk` (184) and a null `bpf_skc_to_tcp_sock`; for
/// `BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB` (4) it adds `!bpf_test_sockopt(skops,
/// sk, 0)` to `nr_active`, and for `BPF_SOCK_OPS_TSTAMP_SENDMSG_CB` (20),
/// `_SCHED_CB` (16), `_SND_SW_CB` (17) and `_ACK_CB` (19) it adds 1 to
/// `nr_snd`, `nr_sched`, `nr_txsw` and `nr_ack` where `bpf_test_delay` answers
/// true. `bpf_test_sockopt` sets and gets `SK_BPF_CB_FLAGS` (1009) of
/// `SOL_SOCKET` (1) through the 4-byte `new` (`SK_BPF_CB_TX_TIMESTAMPING`, 1)
/// and `tmp`, answering 1 where an answer differs from `expected`.
/// `bpf_test_delay` answers false where `bpf_setsockopt`, `bpf_getsockopt`,
/// `bpf_load_hdr_opt` on the zeroed 3-byte `opt` or
/// `bpf_sock_ops_cb_flags_set(skops, 0)` answers anything but `-EOPNOTSUPP`
/// (95); it takes `skops_kern = bpf_cast_to_kern_ctx(skops)`,
/// its `skb` (`struct bpf_sock_ops_kern`), and `shinfo =
/// bpf_core_cast(skb->head + skb->end, struct skb_shared_info)` (`head` and
/// `end` of `struct sk_buff`, `tskey` of `struct skb_shared_info`, each a
/// probe load by name); for a zero `bpf_get_socket_cookie`
/// or a zero `tskey` it answers false; for `_SENDMSG_CB` it copies the
/// `sendmsg_ns` of the socket storage (false for null) into `dinfo`, calls
/// `bpf_sock_ops_enable_tx_tstamp(skops_kern, 0)` and stores `dinfo` under
/// the key; otherwise it looks the key up (false for null), stores the
/// 32-bit delay of its `op` into the value and answers false where the delay
/// reaches `delay_tolerance_nsec`, deleting the key for `_ACK_CB`. The
/// `switch` leaves `delay` unwritten for any other `op`, a value clang
/// chooses freely; the body reads it as 0. `prog_tests/net_timestamping.c`
/// states `ASSERT_OK_PTR(skel, "open and load skel")` on
/// `net_timestamping__open_and_load()`: the kernel loads the two programs.
const _: () = {
    static SK_STG_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC);
    static TIME_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 16, 24, 1024, 0);

    const EOPNOTSUPP: i64 = 95;
    const DELAY_TOLERANCE_NSEC: u64 = 10000000000;

    #[repr(C)]
    struct Bss {
        monitored_pid: u32,
        nr_active: i32,
        nr_snd: i32,
        nr_passive: i32,
        nr_sched: i32,
        nr_txsw: i32,
        nr_ack: i32,
    }

    #[inline(always)]
    fn btf_load<T>(base: *const T, off: usize, size: u32) -> u64 {
        let mut value: u64 = 0;
        bpf_probe_read_kernel(
            (&raw mut value).cast(),
            u64::from(size),
            field_of(base, off),
        );
        value
    }

    #[inline(always)]
    fn bpf_test_sockopt(
        ctx: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        expected: i32,
    ) -> i32 {
        let ctx = ctx.cast::<u8>();
        let mut tmp = 0_i32;
        let new: i32 = 1;
        let opt: i32 = 1009;
        let level: i32 = 1;
        if bpf_setsockopt(
            ctx,
            i64::from(level).cast_unsigned(),
            i64::from(opt).cast_unsigned(),
            (&raw const new).cast(),
            4,
        )
        .cast_signed()
            != i64::from(expected)
        {
            return 1;
        }
        if bpf_getsockopt(
            ctx,
            i64::from(level).cast_unsigned(),
            i64::from(opt).cast_unsigned(),
            (&raw mut tmp).cast(),
            4,
        )
        .cast_signed()
            != i64::from(expected)
            || (expected == 0 && tmp != new)
        {
            return 1;
        }
        0
    }

    #[inline(always)]
    fn bpf_test_access_sockopt(
        ctx: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> bool {
        bpf_test_sockopt(ctx, -95) != 0
    }

    #[inline(always)]
    fn bpf_test_access_load_hdr_opt(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> bool {
        let skops = skops.cast::<u8>();
        let mut opt = [0_u8; 3];
        let load_flags: i32 = 0;
        let ret = low32(
            bpf_load_hdr_opt(
                skops,
                opt.as_mut_ptr(),
                3,
                i64::from(load_flags).cast_unsigned(),
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        i64::from(ret) != -EOPNOTSUPP
    }

    #[inline(always)]
    fn bpf_test_access_cb_flags_set(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> bool {
        let skops = skops.cast::<u8>();
        let ret = low32(bpf_sock_ops_cb_flags_set(skops, 0)).cast_signed();
        i64::from(ret) != -EOPNOTSUPP
    }

    #[inline(always)]
    fn bpf_test_access_bpf_calls(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> bool {
        if bpf_test_access_sockopt(skops) {
            return true;
        }
        if bpf_test_access_load_hdr_opt(skops) {
            return true;
        }
        if bpf_test_access_cb_flags_set(skops) {
            return true;
        }
        false
    }

    #[inline(always)]
    fn bpf_test_delay(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        sk: *const u8,
        sk_stg_map: &'static BpfMap,
        time_map: &'static BpfMap,
        timestamp: u64,
        skb_shared_info_id: u32,
    ) -> bool {
        let mut dinfo = [0_u8; 24];
        let mut key = [0_u8; 16];
        if bpf_test_access_bpf_calls(skops) {
            return false;
        }
        let skops = skops.cast::<u8>();
        let skops_kern = bpf_cast_to_kern_ctx(skops);
        let skb = kernel_pointer::<kernel::SkBuff>(btf_load(
            skops_kern.cast::<kernel::BpfSockOpsKern>(),
            field!(BpfSockOpsKern, skb),
            8,
        ));
        let head = btf_load(skb, field!(SkBuff, head), 8);
        let end = btf_load(skb, field!(SkBuff, end), 4);
        let shinfo = bpf_rdonly_cast(
            ptr::with_exposed_provenance(offset(head.wrapping_add(end))),
            u64::from(skb_shared_info_id),
        )
        .cast::<kernel::SkbSharedInfo>();
        store64(key.as_mut_ptr(), 0, bpf_get_socket_cookie(skops));
        if load64(key.as_ptr(), 0) == 0 {
            return false;
        }
        if load32(skops, 0) == 20 {
            let stg =
                bpf_sk_storage_get(sk_stg_map, sk.cast(), ptr::null_mut(), 0);
            if stg.is_null() {
                return false;
            }
            store64(dinfo.as_mut_ptr(), 0, load64(stg, 0));
            bpf_sock_ops_enable_tx_tstamp(skops_kern, 0);
            store32(
                key.as_mut_ptr(),
                8,
                btf_load(shinfo, field!(SkbSharedInfo, tskey), 4),
            );
            if load32(key.as_ptr(), 8) == 0 {
                return false;
            }
            bpf_map_update_elem(time_map, key.as_ptr(), dinfo.as_ptr(), 0);
            return true;
        }
        store32(
            key.as_mut_ptr(),
            8,
            btf_load(shinfo, field!(SkbSharedInfo, tskey), 4),
        );
        if load32(key.as_ptr(), 8) == 0 {
            return false;
        }
        let val = bpf_map_lookup_elem(time_map, key.as_ptr());
        if val.is_null() {
            return false;
        }
        let delay = match load32(skops, 0) {
            16 => {
                store32(val, 8, timestamp.wrapping_sub(load64(val, 0)));
                load32(val, 8)
            }
            17 => {
                let prior_ts = load32(val, 8).wrapping_add(load64(val, 0));
                store32(val, 12, timestamp.wrapping_sub(prior_ts));
                load32(val, 12)
            }
            19 => {
                let prior_ts = u64::from(
                    low32(load32(val, 12)).wrapping_add(low32(load32(val, 8))),
                )
                .wrapping_add(load64(val, 0));
                store32(val, 16, timestamp.wrapping_sub(prior_ts));
                load32(val, 16)
            }
            _ => 0,
        };
        if delay >= DELAY_TOLERANCE_NSEC {
            return false;
        }
        if load32(skops, 0) == 19 {
            bpf_map_delete_elem(time_map, key.as_ptr());
        }
        true
    }

    #[inline(never)]
    fn trace_tcp_sendmsg_locked(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        bss: &mut Bss,
        pid_tgid: u64,
        ktime_ns: u64,
    ) -> u64 {
        let sk = kernel_pointer::<kernel::Sock>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let sk_stg_map = &raw const SK_STG_MAP;
        let pid = low32(pid_tgid >> 32);
        let timestamp = ktime_ns;
        let flag = low32(btf_load(sk, field!(Sock, sk_bpf_cb_flags), 1));
        if pid != bss.monitored_pid || flag == 0 {
            return 0;
        }
        let stg = bpf_sk_storage_get(sk_stg_map, sk.cast(), ptr::null_mut(), 1);
        if stg.is_null() {
            return 0;
        }
        store64(stg, 0, timestamp);
        bss.nr_snd = bss.nr_snd.wrapping_add(1);
        0
    }

    #[inline(never)]
    fn skops_sockopt(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        bpf_sk: *const u8,
        bss: &mut Bss,
        ktime_ns: u64,
        skb_shared_info_id: u32,
    ) -> u64 {
        let skops = ptr::from_ref(context).cast::<u8>();
        if bpf_sk.is_null() {
            return bounded(1, 0, 1);
        }
        let sk = bpf_skc_to_tcp_sock(bpf_sk.cast());
        if sk.is_null() {
            return bounded(1, 0, 1);
        }
        let delay = || {
            bpf_test_delay(
                ptr::from_ref(context),
                sk,
                &SK_STG_MAP,
                &TIME_MAP,
                ktime_ns,
                skb_shared_info_id,
            )
        };
        match load32(skops, 0) {
            4 => {
                bss.nr_active = bss.nr_active.wrapping_add(i32::from(
                    bpf_test_sockopt(ptr::from_ref(context), 0) == 0,
                ));
            }
            20 => {
                if delay() {
                    bss.nr_snd = bss.nr_snd.wrapping_add(1);
                }
            }
            16 => {
                if delay() {
                    bss.nr_sched = bss.nr_sched.wrapping_add(1);
                }
            }
            17 => {
                if delay() {
                    bss.nr_txsw = bss.nr_txsw.wrapping_add(1);
                }
            }
            19 => {
                if delay() {
                    bss.nr_ack = bss.nr_ack.wrapping_add(1);
                }
            }
            _ => {}
        }
        bounded(1, 0, 1)
    }

    pending!(trace_tcp_sendmsg_locked, skops_sockopt => [LinuxSafe, XDP]);
};

/// `progs/test_misc_tcp_hdr_options.c:304`, `misc_estab` (`sockops`), with
/// the `static` functions of the file and the `static inline` ones of
/// `test_tcp_hdr_options.h` (`tcp_hdrlen`, `skops_tcp_flags`,
/// `clear_hdr_cb_flags`, `set_hdr_cb_flags`, `clear_parse_all_hdr_cb_flags`
/// and the `RET_CG_ERR` macro, which stores `__LINE__` and the error under
/// the `local_port` (68) key of the hash map `lport_linum_map` with
/// `BPF_NOEXIST`, clears the `PARSE_UNKNOWN_HDR_OPT` (32), `WRITE_HDR_OPT`
/// (64) and `PARSE_ALL_HDR_OPT` (16) bits of `bpf_sock_ops_cb_flags` (84)
/// and returns `CG_ERR` (0)), over the `.data` global `last_addr16_n`
/// (`__bpf_htons(1)`) and the `.bss` globals `active_lport_n`,
/// `active_lport_h`, `passive_lport_n`, `passive_lport_h`, `nr_pure_ack`,
/// `nr_data`, `nr_syn`, `nr_fin`, `nr_hwtstamp`, `nodelay_est_ok`,
/// `nodelay_hdr_len_reject` and `nodelay_write_hdr_reject`: for
/// `BPF_SOCK_OPS_TCP_LISTEN_CB` (11) the program keeps the listening port,
/// sets `TCP_SAVE_SYN` (27) and the header callback flags; for
/// `TCP_CONNECT_CB` (3) it sets the flags; for `PARSE_HDR_OPT_CB` (13) it
/// checks the options of the incoming header (`__check_active_hdr_in`: six
/// `bpf_load_hdr_opt` searches through the zeroed 100-byte union `hdr` with
/// the expected answers `-ENOSPC`, `-EINVAL`, 4, `-EINVAL`, `-ENOMSG` and 4,
/// then for a SYN three `bpf_getsockopt` of `TCP_BPF_SYN_IP` (1006) and
/// `TCP_BPF_SYN` (1005) into it) and counts the data, FIN, pure ACK and
/// hardware timestamp packets of the 20-byte TCP header at `skb_data` (192)
/// before `skb_data_end` (200), against `skb_len` (208) and `skb_hwtstamp`
/// (216); for `HDR_OPT_LEN_CB` (14) and `WRITE_HDR_OPT_CB` (15) it sets
/// `TCP_NODELAY` (1), records `-EOPNOTSUPP`, and checks the SYN-ACK of
/// `skb_tcp_flags` (212) or reserves 12 bytes, or stores and searches the
/// 8-byte experimental option `TCPOPT_EXP` (254, magic `0xeB9F`) and the
/// 6-byte option `0xB9` (`-EEXIST` on the second store) and, for a SYN, the
/// window scale option `TCPOPT_WINDOW` (3); for `PASSIVE_ESTABLISHED_CB` (5)
/// it clears `WRITE_HDR_OPT`, checks the saved SYN and the header. Each check
/// that fails runs `RET_CG_ERR` at its line. `prog_tests/tcp_hdr_options.c`
/// states `ASSERT_OK_PTR(misc_skel, "open and load misc test skel")` on
/// `test_misc_tcp_hdr_options__open_and_load()`: the kernel loads the
/// program.
const _: () = {
    static LPORT_LINUM_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 2, 0);

    const ENOSPC: i32 = 28;
    const EINVAL: i32 = 22;
    const ENOMSG: i32 = 42;
    const EEXIST: i32 = 17;
    const EOPNOTSUPP: i32 = 95;

    #[repr(C)]
    struct Bss {
        active_lport_n: u16,
        active_lport_h: u16,
        passive_lport_n: u16,
        passive_lport_h: u16,
        nr_pure_ack: u32,
        nr_data: u32,
        nr_syn: u32,
        nr_fin: u32,
        nr_hwtstamp: u32,
        nodelay_est_ok: bool,
        nodelay_hdr_len_reject: bool,
        nodelay_write_hdr_reject: bool,
    }

    #[inline(always)]
    fn int(value: i64) -> i32 {
        low32(value.cast_unsigned()).cast_signed()
    }

    #[inline(always)]
    fn tcp_hdrlen(th: *const u8) -> u32 {
        low32(((load16(th, 12) >> 4) & 0xf) << 2)
    }

    #[inline(always)]
    fn skops_tcp_flags(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u8 {
        low8(load32(skops.cast(), 212))
    }

    #[inline(always)]
    fn clear_hdr_cb_flags(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) {
        bpf_sock_ops_cb_flags_set(
            skops.cast(),
            i64::from(
                low32(load32(skops.cast(), 84) & !(32 | 64)).cast_signed(),
            )
            .cast_unsigned(),
        );
    }

    #[inline(always)]
    fn set_hdr_cb_flags(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        extra: u32,
    ) {
        bpf_sock_ops_cb_flags_set(
            skops.cast(),
            i64::from(
                (low32(load32(skops.cast(), 84)) | 32 | 64 | extra)
                    .cast_signed(),
            )
            .cast_unsigned(),
        );
    }

    #[inline(always)]
    fn clear_parse_all_hdr_cb_flags(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) {
        bpf_sock_ops_cb_flags_set(
            skops.cast(),
            i64::from(low32(load32(skops.cast(), 84) & !16).cast_signed())
                .cast_unsigned(),
        );
    }

    #[inline(always)]
    fn ret_cg_err(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        lport_linum_map: &'static BpfMap,
        linum: u32,
        err: i32,
    ) -> i32 {
        let mut linum_err = [0_u8; 8];
        store32(linum_err.as_mut_ptr(), 0, u64::from(linum));
        store32(linum_err.as_mut_ptr(), 4, u64::from(err.cast_unsigned()));
        let lport = low32(load32(skops.cast(), 68)).cast_signed();
        bpf_map_update_elem(
            lport_linum_map,
            (&raw const lport).cast(),
            linum_err.as_ptr(),
            1,
        );
        clear_hdr_cb_flags(skops);
        clear_parse_all_hdr_cb_flags(skops);
        0
    }

    #[inline(always)]
    fn check_active_hdr_in_inner(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        check_syn: bool,
        map: &'static BpfMap,
        last_addr16_n: &u16,
        bss: &Bss,
    ) -> i32 {
        let mut hdr = [0_u8; 100];
        let h = hdr.as_mut_ptr();
        let load_flags: u64 = if check_syn { 1 } else { 0 };
        store8(h, 0, 0xB9);
        let ret =
            int(bpf_load_hdr_opt(skops.cast(), h, 2, load_flags).cast_signed());
        if ret != -ENOSPC {
            return ret_cg_err(skops, map, 55, ret);
        }
        store8(h, 1, 4);
        let ret =
            int(bpf_load_hdr_opt(skops.cast(), h, 6, load_flags).cast_signed());
        if ret != -EINVAL {
            return ret_cg_err(skops, map, 62, ret);
        }
        store8(h, 1, 0);
        let ret =
            int(bpf_load_hdr_opt(skops.cast(), h, 6, load_flags).cast_signed());
        if ret != 4
            || load8(h, 1) != 4
            || load8(h, 0) != 0xB9
            || load8(h, 2) != 0xfa
            || load8(h, 3) != 0xce
        {
            return ret_cg_err(skops, map, 69, ret);
        }
        store8(h, 0, 254);
        store8(h, 1, 5);
        store16(h, 2, 0);
        let ret =
            int(bpf_load_hdr_opt(skops.cast(), h, 8, load_flags).cast_signed());
        if ret != -EINVAL {
            return ret_cg_err(skops, map, 78, ret);
        }
        store8(h, 1, 4);
        let ret =
            int(bpf_load_hdr_opt(skops.cast(), h, 8, load_flags).cast_signed());
        if ret != -ENOMSG {
            return ret_cg_err(skops, map, 85, ret);
        }
        store16(h, 2, u64::from(0xeB9F_u16.to_be()));
        let ret =
            int(bpf_load_hdr_opt(skops.cast(), h, 8, load_flags).cast_signed());
        if ret != 4
            || load8(h, 1) != 4
            || load8(h, 0) != 254
            || load16(h, 2) != u64::from(0xeB9F_u16.to_be())
        {
            return ret_cg_err(skops, map, 93, ret);
        }
        if !check_syn {
            return 1;
        }
        let ret =
            int(bpf_getsockopt(skops.cast(), 6, 1006, h, 40).cast_signed());
        if ret != -ENOSPC {
            return ret_cg_err(skops, map, 105, ret);
        }
        if load16(h, 22) != u64::from(*last_addr16_n)
            || load16(h, 38) != u64::from(*last_addr16_n)
        {
            return ret_cg_err(skops, map, 109, 0);
        }
        let ret =
            int(bpf_getsockopt(skops.cast(), 6, 1006, h, 100).cast_signed());
        if ret < 0 {
            return ret_cg_err(skops, map, 113, ret);
        }
        let pth = h.wrapping_add(40);
        if load16(pth, 2) != u64::from(bss.passive_lport_n)
            || load16(pth, 0) != u64::from(bss.active_lport_n)
        {
            return ret_cg_err(skops, map, 117, 0);
        }
        let ret =
            int(bpf_getsockopt(skops.cast(), 6, 1005, h, 100).cast_signed());
        if ret < 0 {
            return ret_cg_err(skops, map, 121, ret);
        }
        if load16(h, 2) != u64::from(bss.passive_lport_n)
            || load16(h, 0) != u64::from(bss.active_lport_n)
        {
            return ret_cg_err(skops, map, 124, 0);
        }
        1
    }

    #[inline(always)]
    fn check_active_syn_in(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        map: &'static BpfMap,
        last_addr16_n: &u16,
        bss: &Bss,
    ) -> i32 {
        check_active_hdr_in_inner(skops, true, map, last_addr16_n, bss)
    }

    #[inline(always)]
    fn check_active_hdr_in(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        packet: &[u8],
        map: &'static BpfMap,
        last_addr16_n: &u16,
        bss: &mut Bss,
    ) -> i32 {
        if check_active_hdr_in_inner(skops, false, map, last_addr16_n, bss) == 0
        {
            return 0;
        }
        let range = packet.as_ptr_range();
        let th = range.start;
        if th.wrapping_add(20) > range.end {
            return ret_cg_err(skops, map, 143, 0);
        }
        if tcp_hdrlen(th) < low32(load32(skops.cast(), 208)) {
            bss.nr_data = bss.nr_data.wrapping_add(1);
        }
        let fin = load8(th, 13) & 1 != 0;
        if fin {
            bss.nr_fin = bss.nr_fin.wrapping_add(1);
        }
        if (load8(th, 13) >> 4) & 1 != 0
            && !fin
            && tcp_hdrlen(th) == low32(load32(skops.cast(), 208))
        {
            bss.nr_pure_ack = bss.nr_pure_ack.wrapping_add(1);
        }
        if load64(skops.cast(), 216) != 0 {
            bss.nr_hwtstamp = bss.nr_hwtstamp.wrapping_add(1);
        }
        1
    }

    #[inline(always)]
    fn active_opt_len(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        map: &'static BpfMap,
    ) -> i32 {
        let err = int(bpf_reserve_hdr_opt(skops.cast(), 12, 0).cast_signed());
        if err != 0 {
            return ret_cg_err(skops, map, 169, err);
        }
        1
    }

    #[inline(always)]
    fn write_active_opt(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        packet: &[u8],
        map: &'static BpfMap,
        bss: &mut Bss,
    ) -> i32 {
        let mut exprm_opt = [0_u8; 8];
        let mut win_scale_opt = [0_u8; 6];
        let mut reg_opt = [0_u8; 6];
        let e = exprm_opt.as_mut_ptr();
        let w = win_scale_opt.as_mut_ptr();
        let r = reg_opt.as_mut_ptr();
        store8(e, 0, 254);
        store8(e, 1, 4);
        store16(e, 2, u64::from(0xeB9F_u16.to_be()));
        store8(r, 0, 0xB9);
        store8(r, 1, 4);
        store8(r, 2, 0xfa);
        store8(r, 3, 0xce);
        store8(w, 0, 3);
        let err = int(bpf_store_hdr_opt(skops.cast(), e, 8, 0).cast_signed());
        if err != 0 {
            return ret_cg_err(skops, map, 195, err);
        }
        let err = int(bpf_store_hdr_opt(skops.cast(), e, 8, 0).cast_signed());
        if err != -EEXIST {
            return ret_cg_err(skops, map, 200, err);
        }
        let err = int(bpf_store_hdr_opt(skops.cast(), r, 6, 0).cast_signed());
        if err != 0 {
            return ret_cg_err(skops, map, 204, err);
        }
        let err = int(bpf_store_hdr_opt(skops.cast(), r, 6, 0).cast_signed());
        if err != -EEXIST {
            return ret_cg_err(skops, map, 207, err);
        }
        let ret = int(bpf_load_hdr_opt(skops.cast(), e, 8, 0).cast_signed());
        if ret != 4
            || load8(e, 1) != 4
            || load8(e, 0) != 254
            || load16(e, 2) != u64::from(0xeB9F_u16.to_be())
        {
            return ret_cg_err(skops, map, 213, ret);
        }
        store8(r, 1, 0);
        let ret = int(bpf_load_hdr_opt(skops.cast(), r, 6, 0).cast_signed());
        if ret != 4
            || load8(r, 1) != 4
            || load8(r, 0) != 0xB9
            || load8(r, 2) != 0xfa
            || load8(r, 3) != 0xce
        {
            return ret_cg_err(skops, map, 219, ret);
        }
        let range = packet.as_ptr_range();
        let th = range.start;
        if th.wrapping_add(20) > range.end {
            return ret_cg_err(skops, map, 223, 0);
        }
        if (load8(th, 13) >> 1) & 1 != 0 {
            bss.active_lport_h = low16(load32(skops.cast(), 68));
            bss.active_lport_n = low16(load16(th, 0));
            let ret =
                int(bpf_load_hdr_opt(skops.cast(), w, 6, 0).cast_signed());
            if ret != 3 || load8(w, 1) != 3 || load8(w, 0) != 3 {
                return ret_cg_err(skops, map, 236, ret);
            }
            let err =
                int(bpf_store_hdr_opt(skops.cast(), w, 6, 0).cast_signed());
            if err != -EEXIST {
                return ret_cg_err(skops, map, 244, err);
            }
        }
        1
    }

    #[inline(always)]
    fn handle_hdr_opt_len(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        map: &'static BpfMap,
        last_addr16_n: &u16,
        bss: &Bss,
    ) -> i32 {
        let tcp_flags = skops_tcp_flags(skops);
        if tcp_flags & 0x12 == 0x12 {
            return check_active_syn_in(skops, map, last_addr16_n, bss);
        }
        if load32(skops.cast(), 68) == u64::from(bss.passive_lport_h) {
            return ret_cg_err(skops, map, 260, 0);
        }
        active_opt_len(skops, map)
    }

    #[inline(always)]
    fn handle_write_hdr_opt(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        packet: &[u8],
        map: &'static BpfMap,
        bss: &mut Bss,
    ) -> i32 {
        if load32(skops.cast(), 68) == u64::from(bss.passive_lport_h) {
            return ret_cg_err(skops, map, 268, 0);
        }
        write_active_opt(skops, packet, map, bss)
    }

    #[inline(always)]
    fn handle_parse_hdr(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        packet: &[u8],
        map: &'static BpfMap,
        last_addr16_n: &u16,
        bss: &mut Bss,
    ) -> i32 {
        if load32(skops.cast(), 68) == u64::from(bss.active_lport_h) {
            return ret_cg_err(skops, map, 279, 0);
        }
        check_active_hdr_in(skops, packet, map, last_addr16_n, bss)
    }

    #[inline(always)]
    fn handle_passive_estab(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        packet: &[u8],
        map: &'static BpfMap,
        last_addr16_n: &u16,
        bss: &mut Bss,
    ) -> i32 {
        bpf_sock_ops_cb_flags_set(
            skops.cast(),
            i64::from(low32(load32(skops.cast(), 84) & !64).cast_signed())
                .cast_unsigned(),
        );
        let err = check_active_syn_in(skops, map, last_addr16_n, bss);
        if err == 0 {
            return err;
        }
        bss.nr_syn = bss.nr_syn.wrapping_add(1);
        check_active_hdr_in(skops, packet, map, last_addr16_n, bss)
    }

    #[inline(never)]
    fn misc_estab(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        packet: &[u8],
        last_addr16_n: &u16,
        bss: &mut Bss,
    ) -> u64 {
        let skops = ptr::from_ref(context);
        let map = &LPORT_LINUM_MAP;
        let true_val: i32 = 1;
        let false_val: i32 = 0;
        let ret = match load32(skops.cast(), 0) {
            11 => {
                bss.passive_lport_h = low16(load32(skops.cast(), 68));
                bss.passive_lport_n = bss.passive_lport_h.to_be();
                bpf_setsockopt(
                    skops.cast(),
                    6,
                    27,
                    (&raw const true_val).cast(),
                    4,
                );
                set_hdr_cb_flags(skops, 0);
                1
            }
            3 => {
                set_hdr_cb_flags(skops, 0);
                1
            }
            13 => handle_parse_hdr(skops, packet, map, last_addr16_n, bss),
            14 => {
                let ret = int(bpf_setsockopt(
                    skops.cast(),
                    6,
                    1,
                    (&raw const true_val).cast(),
                    4,
                )
                .cast_signed());
                if ret == -EOPNOTSUPP {
                    bss.nodelay_hdr_len_reject = true;
                }
                handle_hdr_opt_len(skops, map, last_addr16_n, bss)
            }
            15 => {
                let ret = int(bpf_setsockopt(
                    skops.cast(),
                    6,
                    1,
                    (&raw const true_val).cast(),
                    4,
                )
                .cast_signed());
                if ret == -EOPNOTSUPP {
                    bss.nodelay_write_hdr_reject = true;
                }
                handle_write_hdr_opt(skops, packet, map, bss)
            }
            5 => {
                let ret = int(bpf_setsockopt(
                    skops.cast(),
                    6,
                    1,
                    (&raw const false_val).cast(),
                    4,
                )
                .cast_signed());
                if ret == 0 {
                    bss.nodelay_est_ok = true;
                }
                handle_passive_estab(skops, packet, map, last_addr16_n, bss)
            }
            _ => 1,
        };
        bounded(u64::from(ret.cast_unsigned()), 0, 1)
    }

    pending!(misc_estab => [LinuxSafe, XDP]);
};

/// `progs/test_tcp_hdr_options.c:594`, `estab` (`sockops`), with the
/// `static` functions of the file and the `static inline` ones and the
/// `RET_CG_ERR` macro of `test_tcp_hdr_options.h` (read as for
/// `misc_estab`), over the `.data` globals `test_kind` (`TCPOPT_EXP`, 254)
/// and `test_magic` (`0xeB9F`), which the loader may set to another option
/// kind and magic, the `.bss` global `inherit_cb_flags` and the eight 3-byte
/// packed `struct bpf_test_option` globals (`flags` 0, `max_delack_ms` 1,
/// `rand` 2) `passive_synack_out`, `passive_fin_out`, `passive_estab_in`,
/// `passive_fin_in`, `active_syn_out`, `active_fin_out`, `active_estab_in`
/// and `active_fin_in`, the `BPF_MAP_TYPE_SK_STORAGE` map `hdr_stg_map`
/// (`struct hdr_stg`: `active` 0, `resend_syn` 1, `syncookie` 2, `fastopen`
/// 3) and the hash map `lport_linum_map`: for `BPF_SOCK_OPS_TCP_LISTEN_CB`
/// (11) the program sets `TCP_SAVE_SYN` and the header callback flags with
/// `BPF_SOCK_OPS_STATE_CB_FLAG` (4), for `TCP_CONNECT_CB` (3) the header
/// callback flags; for `HDR_OPT_LEN_CB` (14) it reserves the length
/// `option_total_len` gives the option of the SYN-ACK, the SYN, the FIN,
/// the MSS computation (`args[0]` (4) `BPF_WRITE_HDR_TCP_CURRENT_MSS`, 1),
/// the data packet or the pure ACK of `skb_tcp_flags` (212) and `skb_len`
/// (208); for `WRITE_HDR_OPT_CB` (15) it stores the 8-byte experimental or
/// the 6-byte regular option through `bpf_store_hdr_opt`, setting
/// `OPTION_RESEND` for `args[0]` `BPF_WRITE_HDR_TCP_SYNACK_COOKIE` (2); for
/// `PASSIVE_ESTABLISHED_CB` (5), `ACTIVE_ESTABLISHED_CB` (4) and
/// `PARSE_HDR_OPT_CB` (13) it loads the option of the SYN or the packet
/// through `bpf_load_hdr_opt` into the globals, creates or reads the socket
/// storage of `skops->sk` (184), adjusts the callback flags and sets
/// `TCP_BPF_DELACK_MAX` (1003) and `TCP_BPF_RTO_MIN` (1004) to
/// `max_delack_ms * 1000`. Each check that fails runs `RET_CG_ERR` at its
/// line. `prog_tests/tcp_hdr_options.c` states `ASSERT_OK_PTR(skel, "open
/// and load skel")` on `test_tcp_hdr_options__open_and_load()`: the kernel
/// loads the program.
const _: () = {
    static HDR_STG_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 4, 0, BPF_F_NO_PREALLOC);
    static LPORT_LINUM_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 2, 0);

    const ENOMSG: i32 = 42;
    const ENOENT: i32 = 2;

    #[repr(C)]
    struct Data {
        test_kind: u8,
        test_magic: u16,
    }

    #[repr(C)]
    struct Bss {
        inherit_cb_flags: u32,
        passive_synack_out: [u8; 3],
        passive_fin_out: [u8; 3],
        passive_estab_in: [u8; 3],
        passive_fin_in: [u8; 3],
        active_syn_out: [u8; 3],
        active_fin_out: [u8; 3],
        active_estab_in: [u8; 3],
        active_fin_in: [u8; 3],
    }

    struct Prog<'a> {
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        sk: *const u8,
        packet: &'a [u8],
        hdr_stg_map: &'static BpfMap,
        lport_linum_map: &'static BpfMap,
        data: &'a Data,
        bss: &'a mut Bss,
    }

    #[inline(always)]
    fn int(value: i64) -> i32 {
        low32(value.cast_unsigned()).cast_signed()
    }

    #[inline(always)]
    fn tcp_hdrlen(th: *const u8) -> u32 {
        low32(((load16(th, 12) >> 4) & 0xf) << 2)
    }

    #[inline(always)]
    fn parse_test_option(opt: &mut [u8; 3], start: *const u8) -> i32 {
        let mut at = 0;
        opt[0] = low8(load8(start, at));
        at += 1;
        if 1 & (opt[0] >> 1) != 0 {
            opt[1] = low8(load8(start, at));
            at += 1;
        }
        if 1 & (opt[0] >> 2) != 0 {
            opt[2] = low8(load8(start, at));
        }
        0
    }

    #[inline(always)]
    fn write_test_option(test_opt: &[u8; 3], data: *mut u8) {
        let mut at = 0;
        store8(data, at, u64::from(test_opt[0]));
        at += 1;
        if 1 & (test_opt[0] >> 1) != 0 {
            store8(data, at, u64::from(test_opt[1]));
            at += 1;
        }
        if 1 & (test_opt[0] >> 2) != 0 {
            store8(data, at, u64::from(test_opt[2]));
        }
    }

    #[inline(always)]
    fn load_option(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        data: &Data,
        test_opt: &mut [u8; 3],
        from_syn: bool,
    ) -> i32 {
        let skops = skops.cast::<u8>();
        let mut search_opt = [0_u8; 8];
        let s = search_opt.as_mut_ptr();
        let load_flags: i32 = i32::from(from_syn);
        let flags = i64::from(load_flags).cast_unsigned();
        if data.test_kind == 254 {
            store8(s, 0, 254);
            store8(s, 1, 4);
            store16(s, 2, u64::from(data.test_magic.to_be()));
            store32(s, 4, 0);
            let ret = int(bpf_load_hdr_opt(skops, s, 8, flags).cast_signed());
            if ret < 0 {
                return ret;
            }
            parse_test_option(test_opt, s.wrapping_add(4))
        } else {
            store8(s, 0, u64::from(data.test_kind));
            store8(s, 1, 0);
            store32(s, 2, 0);
            let ret = int(bpf_load_hdr_opt(skops, s, 6, flags).cast_signed());
            if ret < 0 {
                return ret;
            }
            parse_test_option(test_opt, s.wrapping_add(2))
        }
    }

    impl Prog<'_> {
        #[inline(always)]
        fn cb_flags_set(&self, argval: u64) {
            bpf_sock_ops_cb_flags_set(
                self.skops.cast(),
                i64::from(low32(argval).cast_signed()).cast_unsigned(),
            );
        }

        #[inline(always)]
        fn clear_hdr_cb_flags(&self) {
            self.cb_flags_set(load32(self.skops.cast(), 84) & !(32 | 64));
        }

        #[inline(always)]
        fn set_hdr_cb_flags(&self, extra: u32) {
            self.cb_flags_set(
                load32(self.skops.cast(), 84) | 32 | 64 | u64::from(extra),
            );
        }

        #[inline(always)]
        fn clear_parse_all_hdr_cb_flags(&self) {
            self.cb_flags_set(load32(self.skops.cast(), 84) & !16);
        }

        #[inline(always)]
        fn set_parse_all_hdr_cb_flags(&self) {
            self.cb_flags_set(load32(self.skops.cast(), 84) | 16);
        }

        #[inline(always)]
        fn ret_cg_err(&self, linum: u32, err: i32) -> i32 {
            let mut linum_err = [0_u8; 8];
            store32(linum_err.as_mut_ptr(), 0, u64::from(linum));
            store32(linum_err.as_mut_ptr(), 4, u64::from(err.cast_unsigned()));
            let lport = low32(load32(self.skops.cast(), 68)).cast_signed();
            bpf_map_update_elem(
                self.lport_linum_map,
                (&raw const lport).cast(),
                linum_err.as_ptr(),
                1,
            );
            self.clear_hdr_cb_flags();
            self.clear_parse_all_hdr_cb_flags();
            0
        }

        #[inline(always)]
        fn skops_want_cookie(&self) -> bool {
            load32(self.skops.cast(), 4) == 2
        }

        #[inline(always)]
        fn skops_current_mss(&self) -> bool {
            load32(self.skops.cast(), 4) == 1
        }

        #[inline(always)]
        fn option_total_len(&self, flags: u8) -> u8 {
            let mut len: u8 = 1;
            if flags == 0 {
                return 0;
            }
            let mut i: u8 = 1;
            while i < 3 {
                len = len.wrapping_add(u8::from(1 & (flags >> i) != 0));
                i += 1;
            }
            if self.data.test_kind == 254 {
                len.wrapping_add(4)
            } else {
                len.wrapping_add(2)
            }
        }

        #[inline(always)]
        fn store_option(&self, test_opt: &[u8; 3]) -> i32 {
            let mut write_opt = [0_u8; 8];
            let w = write_opt.as_mut_ptr();
            let err = if self.data.test_kind == 254 {
                store8(w, 0, 254);
                store8(w, 1, u64::from(self.option_total_len(test_opt[0])));
                store16(w, 2, u64::from(self.data.test_magic.to_be()));
                store32(w, 4, 0);
                write_test_option(test_opt, w.wrapping_add(4));
                int(bpf_store_hdr_opt(self.skops.cast(), w, 8, 0).cast_signed())
            } else {
                store8(w, 0, u64::from(self.data.test_kind));
                store8(w, 1, u64::from(self.option_total_len(test_opt[0])));
                store32(w, 2, 0);
                write_test_option(test_opt, w.wrapping_add(2));
                int(bpf_store_hdr_opt(self.skops.cast(), w, 6, 0).cast_signed())
            };
            if err != 0 {
                return self.ret_cg_err(109, err);
            }
            1
        }

        #[inline(always)]
        fn reserve(&self, optlen: u8, linum: u32) -> i32 {
            if optlen != 0 {
                let err = int(bpf_reserve_hdr_opt(
                    self.skops.cast(),
                    u64::from(u32::from(optlen)),
                    0,
                )
                .cast_signed());
                if err != 0 {
                    return self.ret_cg_err(linum, err);
                }
            }
            1
        }

        #[inline(always)]
        fn synack_opt_len(&mut self) -> i32 {
            let mut test_opt = [0_u8; 3];
            if self.bss.passive_synack_out[0] == 0 {
                return 1;
            }
            let err = load_option(self.skops, self.data, &mut test_opt, true);
            if err == -ENOMSG {
                return 1;
            }
            if err != 0 {
                return self.ret_cg_err(174, err);
            }
            let optlen = self.option_total_len(self.bss.passive_synack_out[0]);
            self.reserve(optlen, 180)
        }

        #[inline(always)]
        fn write_synack_opt(&self) -> i32 {
            if self.bss.passive_synack_out[0] == 0 {
                return self.ret_cg_err(194, 0);
            }
            let mut opt = self.bss.passive_synack_out;
            if self.skops_want_cookie() {
                opt[0] |= 1;
            }
            self.store_option(&opt)
        }

        #[inline(always)]
        fn syn_opt_len(&self) -> i32 {
            if self.bss.active_syn_out[0] == 0 {
                return 1;
            }
            let optlen = self.option_total_len(self.bss.active_syn_out[0]);
            self.reserve(optlen, 215)
        }

        #[inline(always)]
        fn write_syn_opt(&self) -> i32 {
            if self.bss.active_syn_out[0] == 0 {
                return self.ret_cg_err(224, 0);
            }
            self.store_option(&self.bss.active_syn_out)
        }

        #[inline(always)]
        fn fin_opt_len(&self) -> i32 {
            if self.sk.is_null() {
                return self.ret_cg_err(237, 0);
            }
            let hdr_stg = bpf_sk_storage_get(
                self.hdr_stg_map,
                self.sk.cast(),
                ptr::null_mut(),
                0,
            );
            if hdr_stg.is_null() {
                return self.ret_cg_err(241, 0);
            }
            let opt = if load8(hdr_stg, 0) != 0 {
                &self.bss.active_fin_out
            } else {
                &self.bss.passive_fin_out
            };
            let optlen = self.option_total_len(opt[0]);
            self.reserve(optlen, 252)
        }

        #[inline(always)]
        fn write_fin_opt(&self) -> i32 {
            if self.sk.is_null() {
                return self.ret_cg_err(264, 0);
            }
            let hdr_stg = bpf_sk_storage_get(
                self.hdr_stg_map,
                self.sk.cast(),
                ptr::null_mut(),
                0,
            );
            if hdr_stg.is_null() {
                return self.ret_cg_err(268, 0);
            }
            let opt = if load8(hdr_stg, 0) != 0 {
                &self.bss.active_fin_out
            } else {
                &self.bss.passive_fin_out
            };
            if opt[0] == 0 {
                return self.ret_cg_err(276, 0);
            }
            self.store_option(opt)
        }

        #[inline(always)]
        fn resend_in_ack(&self) -> i32 {
            if self.sk.is_null() {
                return -1;
            }
            let hdr_stg = bpf_sk_storage_get(
                self.hdr_stg_map,
                self.sk.cast(),
                ptr::null_mut(),
                0,
            );
            if hdr_stg.is_null() {
                return -1;
            }
            i32::from(load8(hdr_stg, 1) != 0)
        }

        #[inline(always)]
        fn nodata_opt_len(&self) -> i32 {
            let resend = self.resend_in_ack();
            if resend < 0 {
                return self.ret_cg_err(301, 0);
            }
            if resend != 0 {
                return self.syn_opt_len();
            }
            1
        }

        #[inline(always)]
        fn write_nodata_opt(&self) -> i32 {
            let resend = self.resend_in_ack();
            if resend < 0 {
                return self.ret_cg_err(315, 0);
            }
            if resend != 0 {
                return self.write_syn_opt();
            }
            1
        }

        #[inline(always)]
        fn data_opt_len(&self) -> i32 {
            self.nodata_opt_len()
        }

        #[inline(always)]
        fn write_data_opt(&self) -> i32 {
            self.write_nodata_opt()
        }

        #[inline(always)]
        fn current_mss_opt_len(&self) -> i32 {
            let err = int(bpf_reserve_hdr_opt(
                self.skops.cast(),
                u64::from(u32::from(self.option_total_len(7))),
                0,
            )
            .cast_signed());
            if err != 0 {
                return self.ret_cg_err(343, err);
            }
            1
        }

        #[inline(always)]
        fn handle_hdr_opt_len(&mut self) -> i32 {
            let tcp_flags = low8(load32(self.skops.cast(), 212));
            if tcp_flags & 0x12 == 0x12 {
                return self.synack_opt_len();
            }
            if tcp_flags & 0x02 != 0 {
                return self.syn_opt_len();
            }
            if tcp_flags & 0x01 != 0 {
                return self.fin_opt_len();
            }
            if self.skops_current_mss() {
                return self.current_mss_opt_len();
            }
            if load32(self.skops.cast(), 208) != 0 {
                return self.data_opt_len();
            }
            self.nodata_opt_len()
        }

        #[inline(always)]
        fn handle_write_hdr_opt(&self) -> i32 {
            let tcp_flags = low8(load32(self.skops.cast(), 212));
            if tcp_flags & 0x12 == 0x12 {
                return self.write_synack_opt();
            }
            if tcp_flags & 0x02 != 0 {
                return self.write_syn_opt();
            }
            if tcp_flags & 0x01 != 0 {
                return self.write_fin_opt();
            }
            let range = self.packet.as_ptr_range();
            let th = range.start;
            if th.wrapping_add(20) > range.end {
                return self.ret_cg_err(387, 0);
            }
            if low32(load32(self.skops.cast(), 208)) > tcp_hdrlen(th) {
                return self.write_data_opt();
            }
            self.write_nodata_opt()
        }

        #[inline(always)]
        fn set_delack_max(&self, max_delack_ms: u8) -> i32 {
            let max_delack_us: u32 =
                u32::from(max_delack_ms).wrapping_mul(1000);
            int(bpf_setsockopt(
                self.skops.cast(),
                6,
                1003,
                (&raw const max_delack_us).cast(),
                4,
            )
            .cast_signed())
        }

        #[inline(always)]
        fn set_rto_min(&self, peer_max_delack_ms: u8) -> i32 {
            let min_rto_us: u32 =
                u32::from(peer_max_delack_ms).wrapping_mul(1000);
            int(bpf_setsockopt(
                self.skops.cast(),
                6,
                1004,
                (&raw const min_rto_us).cast(),
                4,
            )
            .cast_signed())
        }

        #[inline(always)]
        fn handle_active_estab(&mut self) -> i32 {
            let mut init_stg = [1_u8, 0, 0, 0];
            let err = load_option(
                self.skops.cast(),
                self.data,
                &mut self.bss.active_estab_in,
                false,
            );
            if err != 0 && err != -ENOMSG {
                return self.ret_cg_err(420, err);
            }
            init_stg[1] = 1 & self.bss.active_estab_in[0];
            if self.sk.is_null()
                || bpf_sk_storage_get(
                    self.hdr_stg_map,
                    self.sk.cast(),
                    init_stg.as_mut_ptr(),
                    1,
                )
                .is_null()
            {
                return self.ret_cg_err(427, 0);
            }
            if init_stg[1] != 0 {
                self.set_parse_all_hdr_cb_flags();
            } else if self.bss.active_fin_out[0] == 0 {
                self.clear_hdr_cb_flags();
            }
            if self.bss.active_syn_out[1] != 0 {
                let err = self.set_delack_max(self.bss.active_syn_out[1]);
                if err != 0 {
                    return self.ret_cg_err(450, err);
                }
            }
            if self.bss.active_estab_in[1] != 0 {
                let err = self.set_rto_min(self.bss.active_estab_in[1]);
                if err != 0 {
                    return self.ret_cg_err(456, err);
                }
            }
            1
        }

        #[inline(always)]
        fn handle_passive_estab(&mut self) -> i32 {
            let mut init_stg = [0_u8; 4];
            self.bss.inherit_cb_flags = low32(load32(self.skops.cast(), 84));
            let mut err = load_option(
                self.skops.cast(),
                self.data,
                &mut self.bss.passive_estab_in,
                true,
            );
            if err == -ENOENT {
                err = load_option(
                    self.skops.cast(),
                    self.data,
                    &mut self.bss.passive_estab_in,
                    false,
                );
                init_stg[2] = 1;
            }
            if err != 0 && err != -ENOMSG {
                return self.ret_cg_err(484, err);
            }
            let range = self.packet.as_ptr_range();
            let th = range.start;
            if th.wrapping_add(20) > range.end {
                return self.ret_cg_err(488, 0);
            }
            if (load8(th, 13) >> 1) & 1 != 0 {
                self.set_parse_all_hdr_cb_flags();
                init_stg[3] = 1;
            } else if self.bss.passive_fin_out[0] == 0 {
                self.clear_hdr_cb_flags();
            }
            if self.sk.is_null()
                || bpf_sk_storage_get(
                    self.hdr_stg_map,
                    self.sk.cast(),
                    init_stg.as_mut_ptr(),
                    1,
                )
                .is_null()
            {
                return self.ret_cg_err(511, 0);
            }
            if self.bss.passive_synack_out[1] != 0 {
                let err = self.set_delack_max(self.bss.passive_synack_out[1]);
                if err != 0 {
                    return self.ret_cg_err(516, err);
                }
            }
            if self.bss.passive_estab_in[1] != 0 {
                let err = self.set_rto_min(self.bss.passive_estab_in[1]);
                if err != 0 {
                    return self.ret_cg_err(522, err);
                }
            }
            1
        }

        #[inline(always)]
        fn handle_parse_hdr(&mut self) -> i32 {
            if self.sk.is_null() {
                return self.ret_cg_err(534, 0);
            }
            let range = self.packet.as_ptr_range();
            let th = range.start;
            if th.wrapping_add(20) > range.end {
                return self.ret_cg_err(538, 0);
            }
            let hdr_stg = bpf_sk_storage_get(
                self.hdr_stg_map,
                self.sk.cast(),
                ptr::null_mut(),
                0,
            );
            if hdr_stg.is_null() {
                return self.ret_cg_err(542, 0);
            }
            if load8(hdr_stg, 1) != 0 || load8(hdr_stg, 3) != 0 {
                self.clear_parse_all_hdr_cb_flags();
            }
            if load8(hdr_stg, 1) != 0 && self.bss.active_fin_out[0] == 0 {
                self.clear_hdr_cb_flags();
            }
            if load8(hdr_stg, 3) != 0 && self.bss.passive_fin_out[0] == 0 {
                self.clear_hdr_cb_flags();
            }
            if load8(th, 13) & 1 != 0 {
                let fin_opt = if load8(hdr_stg, 0) != 0 {
                    &mut self.bss.active_fin_in
                } else {
                    &mut self.bss.passive_fin_in
                };
                let err = load_option(self.skops, self.data, fin_opt, false);
                if err != 0 && err != -ENOMSG {
                    return self.ret_cg_err(588, err);
                }
            }
            1
        }
    }

    #[inline(never)]
    fn estab(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        packet: &[u8],
        data: &Data,
        bss: &mut Bss,
    ) -> u64 {
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(context).cast::<u8>(),
            184,
        ));
        let mut prog = Prog {
            skops: ptr::from_ref(context),
            sk: sk.cast(),
            packet,
            hdr_stg_map: &HDR_STG_MAP,
            lport_linum_map: &LPORT_LINUM_MAP,
            data,
            bss,
        };
        let true_val: i32 = 1;
        let ret = match load32(prog.skops.cast(), 0) {
            11 => {
                bpf_setsockopt(
                    prog.skops.cast(),
                    6,
                    27,
                    (&raw const true_val).cast(),
                    4,
                );
                prog.set_hdr_cb_flags(4);
                1
            }
            3 => {
                prog.set_hdr_cb_flags(0);
                1
            }
            13 => prog.handle_parse_hdr(),
            14 => prog.handle_hdr_opt_len(),
            15 => prog.handle_write_hdr_opt(),
            5 => prog.handle_passive_estab(),
            4 => prog.handle_active_estab(),
            _ => 1,
        };
        bounded(u64::from(ret.cast_unsigned()), 0, 1)
    }

    pending!(estab => [LinuxSafe, XDP]);
};
