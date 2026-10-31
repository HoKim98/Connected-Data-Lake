//! Socket maps: the programs that steer traffic through socket maps and
//! socket hashes, the `sk_skb` stream parsers and verdicts with the packet
//! they read and pull, the `sk_msg` verdicts with the data helpers they
//! apply to a message (`bpf_msg_apply_bytes`, `bpf_msg_cork_bytes`,
//! `bpf_msg_pull_data`, `bpf_msg_push_data`, `bpf_msg_pop_data`), the
//! redirects into a map or a hash, and the `sock_ops` programs that fill
//! the maps.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/test_sockmap_kern.c` and `progs/test_sockhash_kern.c` (the programs
//!   of `progs/test_sockmap_kern.h` over a socket map and a socket hash), with
//!   the verdict `test_sockmap.c` states on the attach of each program the
//!   object loads: `bpf_prog1`, `bpf_prog2`, `bpf_sockmap`, `bpf_prog4`,
//!   `bpf_prog6`, `bpf_prog8`, `bpf_prog9`, `bpf_prog10` of each object.
//! - `progs/sockmap_parse_prog.c`, `progs/sockmap_tcp_msg_prog.c` and
//!   `progs/sockmap_verdict_prog.c`, with the verdicts `test_sockmap` of
//!   `test_maps.c` states on `bpf_prog_test_load`: `bpf_prog1` of the first two
//!   objects, `bpf_prog2`.
//! - `progs/test_sockmap_skb_verdict_attach.c`,
//!   `progs/test_sockmap_progs_query.c`, `progs/test_sockmap_drop_prog.c`,
//!   `progs/test_sockmap_pass_prog.c`, `progs/test_sockmap_change_tail.c`,
//!   `progs/test_sockmap_msg_pop_data.c` and `progs/test_skmsg_load_helpers.c`,
//!   with the verdicts `prog_tests/sockmap_basic.c` states on their
//!   `__open_and_load`: `prog_skb_verdict`; `prog_skb_verdict`,
//!   `prog_skmsg_verdict`; `prog_skb_verdict`; `prog_skb_verdict`,
//!   `prog_skb_verdict_clone`, `prog_skb_parser`, `prog_skb_verdict_ingress`,
//!   `prog_skb_verdict_ingress_strp`; `prog_skb_verdict`; `prog_msg_pop_data`;
//!   `prog_msg_verdict`, `prog_msg_verdict_clone`, `prog_msg_verdict_clone2`,
//!   `prog_skb_verdict`.
//! - `progs/test_sockmap_strp.c`, `progs/test_sockmap_redir.c` and
//!   `progs/test_sockmap_listen.c`, with the verdicts
//!   `prog_tests/sockmap_strp.c`, `prog_tests/sockmap_redir.c` and
//!   `prog_tests/sockmap_listen.c` state on their `__open_and_load`:
//!   `prog_skb_verdict`, `prog_skb_verdict_pass`, `prog_skb_parser`,
//!   `prog_skb_parser_partial`, `prog_skb_parser_resize`; `prog_skb_verdict`,
//!   `prog_msg_verdict`; `prog_stream_parser`, `prog_stream_verdict`,
//!   `prog_skb_verdict`, `prog_msg_verdict`, `prog_reuseport`.
//! - `progs/mptcp_sockmap.c`, with the verdict `prog_tests/mptcp.c` states on
//!   `mptcp_sockmap__open_and_load`: `mptcp_sockmap_inject`,
//!   `mptcp_sockmap_redirect`.
//! - `progs/bench_sockmap_prog.c`, with the verdict `benchs/bench_sockmap.c`
//!   states on `bench_sockmap_prog__open_and_load` ("error loading skel"):
//!   `prog_skb_parser`, `prog_skb_verdict`, `prog_skb_pass`,
//!   `prog_skmsg_verdict`, `prog_skmsg_pass`.
//!
//! `struct bpf_sock_ops` holds 224 bytes (`op` 0, `remote_port` 64,
//! `local_port` 68, `sk` 184); `struct __sk_buff` `len` 0, `data` 76,
//! `data_end` 80, `remote_port` 132 and `local_port` 136; `struct
//! sk_msg_md` 80 bytes (`data` 0, `data_end` 8, `size` 68, `sk` 72).
//! `SK_DROP` is 0 and `SK_PASS` 1; `BPF_F_INGRESS` is 1 and `BPF_NOEXIST`
//! 1; `BPF_SOCK_OPS_ACTIVE_ESTABLISHED_CB` is 4 and
//! `BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB` 5. A `sock_ops` program returns
//! inside `[0, 1]`; the `sk_skb` and `sk_msg` programs return any value.

use core::ptr;

use super::*;

/// `progs/test_sockmap_kern.h:88` to `:321`, the eight programs of
/// `progs/test_sockmap_kern.c` (`TEST_MAP_TYPE` `BPF_MAP_TYPE_SOCKMAP`,
/// `SOCKMAP` defined) and, in the block past this one, of
/// `progs/test_sockhash_kern.c` (`BPF_MAP_TYPE_SOCKHASH`): `bpf_prog1` (the
/// `sk_skb/stream_parser` program) returns the nonzero `int` the key 2 of
/// `sock_skb_opts` holds, or `skb->len`; `bpf_prog2` (`sk_skb/stream_verdict`)
/// reads `local_port` and `remote_port`, picks the key 10 for the local port
/// 10000 and 1 otherwise, keeps `(__u32)skb->data_end - (__u32)skb->data`,
/// switches to the key 3 and the flags of a nonzero `sock_skb_opts[0]`, and
/// returns `bpf_sk_redirect_map(skb, &sock_map, ret, flags)` (or
/// `bpf_sk_redirect_hash` on `&ret`); `bpf_sockmap` (`sockops`) updates
/// `sock_map` with the socket at the key 1 for a passive connection on the
/// local port 10000 and at the key 10 for an active connection whose
/// `bpf_ntohl(remote_port)` reads 10001, `BPF_NOEXIST`, and returns 0;
/// `bpf_prog4`, `bpf_prog6` and `bpf_prog10` (`sk_msg`) apply and cork the
/// bytes of `sock_apply_bytes` and `sock_cork_bytes`, pull, push and pop the
/// ranges the keys 0 to 5 of `sock_bytes` hold, returning `SK_DROP` (or
/// `SK_PASS` for `bpf_prog10`) at a failed push, and return `SK_PASS`, the
/// redirect of `bpf_msg_redirect_map(msg, &sock_map_redir, key, flags)` with
/// the key 2 and the flags of a nonzero `sock_redir_flags[0]`, or `SK_DROP`;
/// `bpf_prog8` returns `SK_DROP` where the apply fails or the lookup answers
/// null; `bpf_prog9` returns `SK_PASS` where `data_end - data` reaches the
/// cork bytes, and corks them otherwise, returning `SK_DROP` at a failed
/// cork. `test_sockmap.c` loads each object with `bpf_object__load` and
/// attaches every program, ending the run at an attach error: the kernel
/// loads the eight programs of each object.
const _: () = {
    #[inline(always)]
    fn redirect_skb(
        skb: *const SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT>,
        map: &'static BpfMap,
        key: &i32,
        flags: u64,
    ) -> i64 {
        bpf_sk_redirect_map(
            skb.cast(),
            map,
            u64::from(key.cast_unsigned()),
            flags,
        )
        .cast_signed()
    }

    #[inline(always)]
    fn redirect_msg(
        msg: *const SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        map: &'static BpfMap,
        key: &i32,
        flags: u64,
    ) -> i64 {
        bpf_msg_redirect_map(
            msg.cast(),
            map,
            u64::from(key.cast_unsigned()),
            flags,
        )
        .cast_signed()
    }

    #[inline(always)]
    fn update(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        map: &'static BpfMap,
        key: &i32,
    ) {
        bpf_sock_map_update(skops.cast(), map, ptr::from_ref(key).cast(), 1);
    }

    sockmap_programs!(BPF_MAP_TYPE_SOCKMAP);

    holds!(bpf_prog1, bpf_sockmap, bpf_prog8 => [LinuxSafe, XDP]);
    pending!(
        bpf_prog2,
        bpf_prog4,
        bpf_prog6,
        bpf_prog9,
        bpf_prog10,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_sockmap_kern.h:88` to `:321` as `progs/test_sockhash_kern.c`
/// compiles it (`BPF_MAP_TYPE_SOCKHASH`, `SOCKMAP` undefined): the programs
/// of the block above with `bpf_sk_redirect_hash`, `bpf_msg_redirect_hash`
/// and `bpf_sock_hash_update` on the address of the key. `test_sockmap.c`
/// loads and attaches the object the same way: the kernel loads the eight
/// programs.
const _: () = {
    #[inline(always)]
    fn redirect_skb(
        skb: *const SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT>,
        map: &'static BpfMap,
        key: &i32,
        flags: u64,
    ) -> i64 {
        bpf_sk_redirect_hash(skb.cast(), map, ptr::from_ref(key).cast(), flags)
            .cast_signed()
    }

    #[inline(always)]
    fn redirect_msg(
        msg: *const SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        map: &'static BpfMap,
        key: &i32,
        flags: u64,
    ) -> i64 {
        bpf_msg_redirect_hash(msg.cast(), map, ptr::from_ref(key).cast(), flags)
            .cast_signed()
    }

    #[inline(always)]
    fn update(
        skops: *const BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        map: &'static BpfMap,
        key: &i32,
    ) {
        bpf_sock_hash_update(skops.cast(), map, ptr::from_ref(key).cast(), 1);
    }

    sockmap_programs!(BPF_MAP_TYPE_SOCKHASH);

    holds!(bpf_prog1, bpf_sockmap, bpf_prog8 => [LinuxSafe, XDP]);
    pending!(
        bpf_prog2,
        bpf_prog4,
        bpf_prog6,
        bpf_prog9,
        bpf_prog10,
        => [LinuxSafe, XDP]
    );
};

/// The eight programs of `progs/test_sockmap_kern.h`, spelled once for the
/// socket map and the socket hash objects: each block names its
/// `redirect_skb`, `redirect_msg` and `update`, the forms `SOCKMAP`
/// selects, and the map type `TEST_MAP_TYPE` of `sock_map` and
/// `sock_map_redir` (20 entries of a 4-byte key and a 4-byte value); the
/// arrays `sock_apply_bytes`, `sock_cork_bytes`, `sock_bytes`,
/// `sock_redir_flags` and `sock_skb_opts` hold 1, 1, 6, 1 and 3 `int`
/// values. Each program addresses each map through its own `ld_imm64`.
#[rustc_macro_transparency = "semiopaque"]
macro sockmap_programs($map_type:ident) {
    static SOCK_MAP: BpfMap = BpfMap::new($map_type, 4, 4, 20, 0);
    static SOCK_MAP_REDIR: BpfMap = BpfMap::new($map_type, 4, 4, 20, 0);
    static SOCK_APPLY_BYTES: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static SOCK_CORK_BYTES: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static SOCK_BYTES: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 6, 0);
    static SOCK_REDIR_FLAGS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static SOCK_SKB_OPTS: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 3, 0);

    #[inline(never)]
    fn bpf_prog1(
        context: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_PARSER>,
    ) -> u64 {
        let sock_skb_opts = &raw const SOCK_SKB_OPTS;
        let two: i32 = 2;
        let f = bpf_map_lookup_elem(sock_skb_opts, ptr::from_ref(&two).cast());
        if !f.is_null() && load32(f, 0) != 0 {
            return i64::from(low32(load32(f, 0)).cast_signed())
                .cast_unsigned();
        }
        load32(core::ptr::from_ref(context).cast::<u8>(), 0)
    }

    #[inline(never)]
    fn bpf_prog2(
        context: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT>,
        packet: &[u8],
    ) -> u64 {
        let sock_skb_opts = &raw const SOCK_SKB_OPTS;
        let skb = core::ptr::from_ref(context).cast::<u8>();
        let lport = low32(load32(skb, 136));
        let _rport = low32(load32(skb, 132));
        let zero: i32 = 0;
        let mut flags: u64 = 0;
        let mut ret: i32 = if lport == 10000 { 10 } else { 1 };
        let range = packet.as_ptr_range();
        let _len = low32(address(range.end))
            .wrapping_sub(low32(address(range.start)))
            .cast_signed();
        let f = bpf_map_lookup_elem(sock_skb_opts, ptr::from_ref(&zero).cast());
        if !f.is_null() && load32(f, 0) != 0 {
            ret = 3;
            flags =
                i64::from(low32(load32(f, 0)).cast_signed()).cast_unsigned();
        }
        redirect_skb(core::ptr::from_ref(context), &SOCK_MAP, &ret, flags)
            .cast_unsigned()
    }

    #[inline(never)]
    fn bpf_sockmap(
        context: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u64 {
        let skops = core::ptr::from_ref(context).cast::<u8>();
        let op = low32(load32(skops, 0)).cast_signed();
        match op {
            5 => {
                let lport = low32(load32(skops, 68));
                let _rport = low32(load32(skops, 64));
                if lport == 10000 {
                    let ret: i32 = 1;
                    update(core::ptr::from_ref(context), &SOCK_MAP, &ret);
                }
            }
            4 => {
                let _lport = low32(load32(skops, 68));
                let rport = low32(load32(skops, 64));
                if rport.swap_bytes() == 10001 {
                    let ret: i32 = 10;
                    update(core::ptr::from_ref(context), &SOCK_MAP, &ret);
                }
            }
            _ => {}
        }
        bounded(0, 0, 1)
    }

    #[inline(always)]
    fn apply_cork_pull_push_pop(
        msg: *const SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        sock_apply_bytes: &'static BpfMap,
        sock_cork_bytes: &'static BpfMap,
        sock_bytes: &'static BpfMap,
    ) -> Option<i64> {
        let keys: [i32; 6] = [0, 1, 2, 3, 4, 5];
        let key = |i: usize| ptr::from_ref(&keys[i]).cast::<u8>();
        let int = |p: *const u8| low32(load32(p, 0));
        let bytes = bpf_map_lookup_elem(sock_apply_bytes, key(0));
        if !bytes.is_null() {
            bpf_msg_apply_bytes(msg.cast(), u64::from(int(bytes)));
        }
        let bytes = bpf_map_lookup_elem(sock_cork_bytes, key(0));
        if !bytes.is_null() {
            bpf_msg_cork_bytes(msg.cast(), u64::from(int(bytes)));
        }
        let start = bpf_map_lookup_elem(sock_bytes, key(0));
        let end = bpf_map_lookup_elem(sock_bytes, key(1));
        if !start.is_null() && !end.is_null() {
            bpf_msg_pull_data(
                msg.cast(),
                u64::from(int(start)),
                u64::from(int(end)),
                0,
            );
        }
        let start_push = bpf_map_lookup_elem(sock_bytes, key(2));
        let end_push = bpf_map_lookup_elem(sock_bytes, key(3));
        if !start_push.is_null() && !end_push.is_null() {
            let err = bpf_msg_push_data(
                msg.cast(),
                u64::from(int(start_push)),
                u64::from(int(end_push)),
                0,
            )
            .cast_signed();
            if low32(err.cast_unsigned()) != 0 {
                return None;
            }
        }
        let start_pop = bpf_map_lookup_elem(sock_bytes, key(4));
        let pop = bpf_map_lookup_elem(sock_bytes, key(5));
        if !start_pop.is_null() && !pop.is_null() {
            bpf_msg_pop_data(
                msg.cast(),
                u64::from(int(start_pop)),
                u64::from(int(pop)),
                0,
            );
        }
        Some(0)
    }

    #[inline(never)]
    fn bpf_prog4(
        context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
        if apply_cork_pull_push_pop(
            core::ptr::from_ref(context),
            &SOCK_APPLY_BYTES,
            &SOCK_CORK_BYTES,
            &SOCK_BYTES,
        )
        .is_none()
        {
            return 0;
        }
        1
    }

    #[inline(never)]
    fn bpf_prog6(
        context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
        let sock_redir_flags = &raw const SOCK_REDIR_FLAGS;
        let zero: i32 = 0;
        let mut key: i32 = 0;
        let mut flags: u64 = 0;
        if apply_cork_pull_push_pop(
            core::ptr::from_ref(context),
            &SOCK_APPLY_BYTES,
            &SOCK_CORK_BYTES,
            &SOCK_BYTES,
        )
        .is_none()
        {
            return 0;
        }
        let f =
            bpf_map_lookup_elem(sock_redir_flags, ptr::from_ref(&zero).cast());
        if !f.is_null() && load32(f, 0) != 0 {
            key = 2;
            flags =
                i64::from(low32(load32(f, 0)).cast_signed()).cast_unsigned();
        }
        redirect_msg(core::ptr::from_ref(context), &SOCK_MAP_REDIR, &key, flags)
            .cast_unsigned()
    }

    #[inline(never)]
    fn bpf_prog8(
        context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        packet: &[u8],
    ) -> u64 {
        let sock_apply_bytes = &raw const SOCK_APPLY_BYTES;
        let msg = core::ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let zero: i32 = 0;
        let bytes =
            bpf_map_lookup_elem(sock_apply_bytes, ptr::from_ref(&zero).cast());
        if !bytes.is_null() {
            let ret =
                bpf_msg_apply_bytes(msg, u64::from(low32(load32(bytes, 0))))
                    .cast_signed();
            if low32(ret.cast_unsigned()) != 0 {
                return 0;
            }
        } else {
            return 0;
        }
        let _data_end = range.end;
        let _data = range.start;
        1
    }

    #[inline(never)]
    fn bpf_prog9(
        context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        packet: &[u8],
    ) -> u64 {
        let sock_cork_bytes = &raw const SOCK_CORK_BYTES;
        let msg = core::ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let zero: i32 = 0;
        let bytes =
            bpf_map_lookup_elem(sock_cork_bytes, ptr::from_ref(&zero).cast());
        if !bytes.is_null() {
            let cork = i64::from(low32(load32(bytes, 0)).cast_signed())
                .cast_unsigned();
            if address(range.end).wrapping_sub(address(range.start)) >= cork {
                return 1;
            }
            let ret =
                bpf_msg_cork_bytes(msg, u64::from(low32(load32(bytes, 0))))
                    .cast_signed();
            if low32(ret.cast_unsigned()) != 0 {
                return 0;
            }
        }
        1
    }

    #[inline(never)]
    fn bpf_prog10(
        context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
        if apply_cork_pull_push_pop(
            core::ptr::from_ref(context),
            &SOCK_APPLY_BYTES,
            &SOCK_CORK_BYTES,
            &SOCK_BYTES,
        )
        .is_none()
        {
            return 1;
        }
        0
    }
}

/// `progs/sockmap_parse_prog.c:6`, `progs/sockmap_tcp_msg_prog.c:7` and
/// `progs/sockmap_verdict_prog.c:35`, the three `bpf_prog1`/`bpf_prog2`
/// programs `test_sockmap` of `test_maps.c` loads: the `sk_skb1` program
/// returns `skb->len`; the `sk_msg1` program returns `SK_PASS`; the `sk_skb2`
/// program reads `local_port` and `remote_port`, pulls 8 bytes with
/// `bpf_skb_pull_data` where fewer than 8 stand past `data` (returning
/// `SK_DROP` where the pull fails or the pulled packet still ends short),
/// takes the map selector `d[0]` and the key `d[1]`, writes `0xd`, `0xe`,
/// `0xa`, `0xd`, `0xb`, `0xe`, `0xe`, `0xf` into `d[0]` to `d[7]`, and
/// returns `bpf_sk_redirect_map` into `sock_map_rx` for a zero selector and
/// into `sock_map_tx` otherwise. The file ends the run with "Failed to load
/// SK_SKB parse prog\n", "Failed to load SK_SKB msg prog\n" and "Failed to
/// load SK_SKB verdict prog\n" where `bpf_prog_test_load` answers an error:
/// the kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn bpf_prog1(context: &SkBuff<BPF_PROG_TYPE_SK_SKB>) -> u64 {
        load32(core::ptr::from_ref(context).cast::<u8>(), 0)
    }

    holds!(bpf_prog1 => [LinuxSafe, XDP]);
};

const _: () = {
    #[inline(never)]
    fn bpf_prog1(_msg: &SkMsgMd<BPF_PROG_TYPE_SK_MSG>) -> u64 {
        1
    }

    holds!(bpf_prog1 => [LinuxSafe, XDP]);
};

const _: () = {
    static SOCK_MAP_RX: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 4, 20, 0);
    static SOCK_MAP_TX: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 4, 20, 0);

    #[inline(never)]
    fn bpf_prog2(
        context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
        packet: &mut [u8],
        pulled: &mut [u8],
    ) -> u64 {
        let skb = core::ptr::from_ref(context).cast::<u8>();
        let range = packet.as_mut_ptr_range();
        let mut data = range.start;
        let _lport = load32(skb, 136);
        let _rport = load32(skb, 132);
        let mut d = data;
        if data.wrapping_add(8) > range.end {
            if bpf_skb_pull_data(skb, 8).cast_signed() != 0 {
                return 0;
            }
            let pulled = pulled.as_mut_ptr_range();
            data = pulled.start;
            if data.wrapping_add(8) > pulled.end {
                return 0;
            }
            d = data;
        }
        let map = load8(d, 0);
        let sk = load8(d, 1);
        store8(d, 0, 0xd);
        store8(d, 1, 0xe);
        store8(d, 2, 0xa);
        store8(d, 3, 0xd);
        store8(d, 4, 0xb);
        store8(d, 5, 0xe);
        store8(d, 6, 0xe);
        store8(d, 7, 0xf);
        if map == 0 {
            let sock_map_rx = &raw const SOCK_MAP_RX;
            return bpf_sk_redirect_map(
                skb,
                sock_map_rx,
                u64::from(low32(sk)),
                0,
            )
            .cast_signed()
            .cast_unsigned();
        }
        let sock_map_tx = &raw const SOCK_MAP_TX;
        bpf_sk_redirect_map(skb, sock_map_tx, u64::from(low32(sk)), 0)
    }

    pending!(bpf_prog2 => [LinuxSafe, XDP]);
};

/// `progs/test_sockmap_skb_verdict_attach.c:13`,
/// `progs/test_sockmap_progs_query.c:13` and `:19` and
/// `progs/test_sockmap_drop_prog.c:27`: the `sk_skb/verdict` program returns
/// `SK_DROP`; the `sk_skb` and `sk_msg` programs of the query object return
/// `SK_PASS`; the `sk_skb` program of the drop object returns `SK_DROP`.
/// `prog_tests/sockmap_basic.c` states `ASSERT_OK_PTR(skel, ...)` on each
/// `__open_and_load`: the kernel loads the four programs.
const _: () = {
    #[inline(never)]
    fn prog_skb_verdict(
        _skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_VERDICT>,
    ) -> u64 {
        0
    }

    holds!(prog_skb_verdict => [LinuxSafe, XDP]);
};

const _: () = {
    #[inline(never)]
    fn prog_skb_verdict(_skb: &SkBuff<BPF_PROG_TYPE_SK_SKB>) -> u64 {
        1
    }

    #[inline(never)]
    fn prog_skmsg_verdict(
        _msg: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
    ) -> u64 {
        1
    }

    holds!(prog_skb_verdict, prog_skmsg_verdict => [LinuxSafe, XDP]);
};

const _: () = {
    #[inline(never)]
    fn prog_skb_verdict(_skb: &SkBuff<BPF_PROG_TYPE_SK_SKB>) -> u64 {
        0
    }

    holds!(prog_skb_verdict => [LinuxSafe, XDP]);
};

/// `progs/test_sockmap_pass_prog.c:27` to `:59`: two `sk_skb/stream_verdict`
/// programs return `SK_PASS` (the second storing 1 into the global
/// `clone_called` first), the `sk_skb/stream_parser` `prog_skb_parser`
/// returns `SK_PASS`, `prog_skb_verdict_ingress` returns
/// `bpf_sk_redirect_map(skb, &sock_map_rx, one, BPF_F_INGRESS)` and
/// `prog_skb_verdict_ingress_strp` returns `skb->len`.
/// `prog_tests/sockmap_basic.c` states `ASSERT_OK_PTR(skel, ...)` on each of
/// its thirteen `test_sockmap_pass_prog__open_and_load`: the kernel loads
/// the five programs.
const _: () = {
    static SOCK_MAP_RX: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 4, 20, 0);

    #[inline(never)]
    fn prog_skb_verdict(
        _skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT>,
    ) -> u64 {
        1
    }

    #[inline(never)]
    fn prog_skb_verdict_clone(
        _skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT>,
        clone_called: &mut i32,
    ) -> u64 {
        *clone_called = 1;
        1
    }

    #[inline(never)]
    fn prog_skb_parser(
        _skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_PARSER>,
    ) -> u64 {
        1
    }

    #[inline(never)]
    fn prog_skb_verdict_ingress(
        skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT>,
    ) -> u64 {
        let sock_map_rx = &raw const SOCK_MAP_RX;
        let one: i32 = 1;
        bpf_sk_redirect_map(
            core::ptr::from_ref(skb).cast::<u8>(),
            sock_map_rx,
            u64::from(one.cast_unsigned()),
            1,
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn prog_skb_verdict_ingress_strp(
        skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_PARSER>,
    ) -> u64 {
        load32(core::ptr::from_ref(skb).cast::<u8>(), 0)
    }

    holds!(
        prog_skb_verdict,
        prog_skb_verdict_clone,
        prog_skb_parser,
        prog_skb_verdict_ingress,
        prog_skb_verdict_ingress_strp,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_sockmap_change_tail.c:21`, `prog_skb_verdict`: the `sk_skb`
/// program pulls 1 byte with `bpf_skb_pull_data`, returns `SK_PASS` where
/// the pulled packet holds no byte, and stores into the global
/// `change_tail_ret` the answer of `bpf_skb_change_tail` to `skb->len - 1`
/// for a first byte `'T'`, to `skb->len + 1` for `'G'` and to
/// `BPF_SKB_MAX_LEN` (`PAGE_SIZE << 2`, 16384) for `'E'`, returning
/// `SK_PASS`. `prog_tests/sockmap_basic.c` states `ASSERT_OK_PTR(skel, ...)`
/// on `test_sockmap_change_tail__open_and_load`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn prog_skb_verdict(
        context: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
        pulled: &[u8],
        change_tail_ret: &mut i64,
    ) -> u64 {
        let skb = core::ptr::from_ref(context).cast::<u8>();
        bpf_skb_pull_data(skb, 1);
        let range = pulled.as_ptr_range();
        let data = range.start;
        if data.wrapping_add(1) > range.end {
            return 1;
        }
        let first = load8(data, 0);
        if first == u64::from(b'T') {
            *change_tail_ret = bpf_skb_change_tail(
                skb,
                u64::from(low32(load32(skb, 0)).wrapping_sub(1)),
                0,
            )
            .cast_signed();
            return 1;
        } else if first == u64::from(b'G') {
            *change_tail_ret = bpf_skb_change_tail(
                skb,
                u64::from(low32(load32(skb, 0)).wrapping_add(1)),
                0,
            )
            .cast_signed();
            return 1;
        } else if first == u64::from(b'E') {
            *change_tail_ret =
                bpf_skb_change_tail(skb, u64::from(4096_u32 << 2), 0)
                    .cast_signed();
            return 1;
        }
        1
    }

    pending!(prog_skb_verdict => [LinuxSafe, XDP]);
};

/// `progs/test_sockmap_msg_pop_data.c:18`, `prog_msg_pop_data`: the `sk_msg`
/// program returns `SK_PASS` where `msg->size` (68) stands at or below
/// `POP_START` (`0x48a3`), and otherwise stores into `pop_data_ret` the
/// answer of `bpf_msg_pop_data(msg, POP_START, POP_LEN, 0)` with `POP_LEN`
/// `0xfffffffd`, returning `SK_PASS`. `prog_tests/sockmap_basic.c` states
/// `ASSERT_OK_PTR(skel, ...)` on its `__open_and_load`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn prog_msg_pop_data(
        context: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        pop_data_ret: &mut i64,
    ) -> u64 {
        let msg = core::ptr::from_ref(context).cast::<u8>();
        if load32(msg, 68) <= 0x48a3 {
            return 1;
        }
        *pop_data_ret =
            bpf_msg_pop_data(msg, 0x48a3, 0xfffffffd, 0).cast_signed();
        1
    }

    pending!(prog_msg_pop_data => [LinuxSafe, XDP]);
};

/// `progs/test_skmsg_load_helpers.c:47` to `:66`: the three `sk_msg`
/// programs run the `static` `prog_msg_verdict_common`, which takes
/// `bpf_get_current_task()` as a task address, gets the 8-byte storage of
/// `msg->sk` (72) in `socket_storage` with `BPF_SK_STORAGE_GET_F_CREATE`
/// (1), returns `SK_DROP` at a null answer, stores the upper half of
/// `bpf_get_current_pid_tgid()` into it, reads the `tgid` of the task
/// (2804 on the x86-64 kernel BTF) with `bpf_probe_read_kernel` of 4 bytes,
/// picks `SK_DROP` where it differs, deletes the storage and returns the
/// verdict; the `sk_skb/stream_verdict` program returns `SK_PASS`.
/// `prog_tests/sockmap_basic.c` states `ASSERT_OK_PTR(skel,
/// "test_skmsg_load_helpers__open_and_load")`: the kernel loads the four
/// programs.
const _: () = {
    static SOCKET_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn prog_msg_verdict_common(
        msg: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        socket_storage: &'static BpfMap,
        pid_tgid: u64,
    ) -> i32 {
        let task: *const u8 =
            ptr::with_exposed_provenance(offset(bpf_get_current_task()));
        let mut verdict: i32 = 1;
        let pid = low32(pid_tgid >> 32);
        let sk = kernel_pointer::<Socket>(load64(
            ptr::from_ref(msg).cast::<u8>(),
            72,
        ));
        let sk_stg =
            bpf_sk_storage_get(socket_storage, sk.cast(), ptr::null_mut(), 1);
        if sk_stg.is_null() {
            return 0;
        }
        store64(sk_stg, 0, u64::from(pid));
        let mut tpid: u32 = 0;
        bpf_probe_read_kernel(
            ptr::from_mut(&mut tpid).cast(),
            4,
            task.wrapping_add(2804),
        );
        if pid != tpid {
            verdict = 0;
        }
        bpf_sk_storage_delete(socket_storage, sk.cast());
        verdict
    }

    #[inline(never)]
    fn prog_msg_verdict(
        msg: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        pid_tgid: u64,
    ) -> u64 {
        i64::from(prog_msg_verdict_common(msg, &SOCKET_STORAGE, pid_tgid))
            .cast_unsigned()
    }

    #[inline(never)]
    fn prog_msg_verdict_clone(
        msg: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        pid_tgid: u64,
    ) -> u64 {
        i64::from(prog_msg_verdict_common(msg, &SOCKET_STORAGE, pid_tgid))
            .cast_unsigned()
    }

    #[inline(never)]
    fn prog_msg_verdict_clone2(
        msg: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        pid_tgid: u64,
    ) -> u64 {
        i64::from(prog_msg_verdict_common(msg, &SOCKET_STORAGE, pid_tgid))
            .cast_unsigned()
    }

    #[inline(never)]
    fn prog_skb_verdict(
        _skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT>,
    ) -> u64 {
        1
    }

    holds!(prog_skb_verdict => [LinuxSafe, XDP]);
    pending!(
        prog_msg_verdict,
        prog_msg_verdict_clone,
        prog_msg_verdict_clone2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_sockmap_strp.c:14` to `:58`: `prog_skb_verdict` returns
/// `SK_PASS` where `skb->len` passes the global `verdict_max_size` (10000)
/// and `bpf_sk_redirect_map(skb, &sock_map, one, 0)` otherwise;
/// `prog_skb_verdict_pass` returns `SK_PASS`; the parsers return
/// `skb->len`, 0 below 4 bytes and 10 otherwise, and `skb->len` after
/// `bpf_skb_change_tail(skb, skb->len, 0)`. `prog_tests/sockmap_strp.c`
/// states `ASSERT_OK_PTR(strp, "test_sockmap_strp__open_and_load")`: the
/// kernel loads the five programs.
const _: () = {
    static SOCK_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 4, 20, 0);

    #[inline(never)]
    fn prog_skb_verdict(
        skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT>,
        verdict_max_size: &i32,
    ) -> u64 {
        let sock_map = &raw const SOCK_MAP;
        let one: u32 = 1;
        if load32(core::ptr::from_ref(skb).cast::<u8>(), 0)
            > u64::from(verdict_max_size.cast_unsigned())
        {
            return 1;
        }
        bpf_sk_redirect_map(
            core::ptr::from_ref(skb).cast::<u8>(),
            sock_map,
            u64::from(one),
            0,
        )
    }

    #[inline(never)]
    fn prog_skb_verdict_pass(
        _skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT>,
    ) -> u64 {
        1
    }

    #[inline(never)]
    fn prog_skb_parser(
        skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_PARSER>,
    ) -> u64 {
        load32(core::ptr::from_ref(skb).cast::<u8>(), 0)
    }

    #[inline(never)]
    fn prog_skb_parser_partial(
        skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_PARSER>,
    ) -> u64 {
        if load32(core::ptr::from_ref(skb).cast::<u8>(), 0) < 4 {
            return 0;
        }
        10
    }

    #[inline(never)]
    fn prog_skb_parser_resize(
        skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_PARSER>,
    ) -> u64 {
        bpf_skb_change_tail(
            core::ptr::from_ref(skb).cast::<u8>(),
            u64::from(low32(load32(core::ptr::from_ref(skb).cast::<u8>(), 0))),
            0,
        );
        load32(core::ptr::from_ref(skb).cast::<u8>(), 0)
    }

    holds!(
        prog_skb_verdict,
        prog_skb_verdict_pass,
        prog_skb_parser,
        prog_skb_parser_partial,
        => [LinuxSafe, XDP]
    );
    pending!(prog_skb_parser_resize => [LinuxSafe, XDP]);
};

/// `progs/test_sockmap_redir.c:65` and `:66`, `prog_skb_verdict` and
/// `prog_msg_verdict` (`DEFINE_PROG`): each program takes the verdict of
/// `bpf_sk_redirect_map` or `bpf_msg_redirect_map` on `sock_map` at the key
/// 0 for the global `redirect_type` `BPF_MAP_TYPE_SOCKMAP` (15), of the hash
/// form on `sock_hash` at the frame key 0 for `BPF_MAP_TYPE_SOCKHASH` (18),
/// with the global `redirect_flags`, and `redirect_type - __MAX_BPF_MAP_TYPE`
/// (36) otherwise, adds 1 to the `unsigned int` the lookup of the verdict
/// in `verdict_map` answers where it stands non-null, and returns the
/// verdict. `prog_tests/sockmap_redir.c` states `ASSERT_OK_PTR(skel,
/// "open_and_load")` on `test_sockmap_redir__open_and_load`: the kernel
/// loads the two programs.
const _: () = {
    static SOCK_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 8, 1, 0);
    static SOCK_HASH: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKHASH, 4, 8, 1, 0);
    static VERDICT_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 2, 0);

    #[inline(never)]
    fn prog_skb_verdict(
        data: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
        redirect_type: &i32,
        redirect_flags: &i32,
    ) -> u64 {
        let data = ptr::from_ref(data).cast::<u8>();
        let sock_map = &raw const SOCK_MAP;
        let sock_hash = &raw const SOCK_HASH;
        let verdict_map = &raw const VERDICT_MAP;
        let flags = i64::from(*redirect_flags).cast_unsigned();
        let verdict: i32 = if *redirect_type == 15 {
            low32(
                bpf_sk_redirect_map(data, sock_map, 0, flags)
                    .cast_signed()
                    .cast_unsigned(),
            )
            .cast_signed()
        } else if *redirect_type == 18 {
            let key: u32 = 0;
            low32(
                bpf_sk_redirect_hash(
                    data,
                    sock_hash,
                    ptr::from_ref(&key).cast(),
                    flags,
                )
                .cast_signed()
                .cast_unsigned(),
            )
            .cast_signed()
        } else {
            redirect_type.wrapping_sub(36)
        };
        let count =
            bpf_map_lookup_elem(verdict_map, ptr::from_ref(&verdict).cast());
        if !count.is_null() {
            store32(count, 0, load32(count, 0).wrapping_add(1));
        }
        i64::from(verdict).cast_unsigned()
    }

    #[inline(never)]
    fn prog_msg_verdict(
        data: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        redirect_type: &i32,
        redirect_flags: &i32,
    ) -> u64 {
        let data = ptr::from_ref(data).cast::<u8>();
        let sock_map = &raw const SOCK_MAP;
        let sock_hash = &raw const SOCK_HASH;
        let verdict_map = &raw const VERDICT_MAP;
        let flags = i64::from(*redirect_flags).cast_unsigned();
        let verdict: i32 = if *redirect_type == 15 {
            low32(
                bpf_msg_redirect_map(data, sock_map, 0, flags)
                    .cast_signed()
                    .cast_unsigned(),
            )
            .cast_signed()
        } else if *redirect_type == 18 {
            let key: u32 = 0;
            low32(
                bpf_msg_redirect_hash(
                    data,
                    sock_hash,
                    ptr::from_ref(&key).cast(),
                    flags,
                )
                .cast_signed()
                .cast_unsigned(),
            )
            .cast_signed()
        } else {
            redirect_type.wrapping_sub(36)
        };
        let count =
            bpf_map_lookup_elem(verdict_map, ptr::from_ref(&verdict).cast());
        if !count.is_null() {
            store32(count, 0, load32(count, 0).wrapping_add(1));
        }
        i64::from(verdict).cast_unsigned()
    }

    holds!(prog_skb_verdict, prog_msg_verdict => [LinuxSafe, XDP]);
};

/// `progs/test_sockmap_listen.c:49` to `:138`: `prog_stream_parser` returns
/// the nonzero `int` the key 0 of `parser_map` holds, or `skb->len`;
/// `prog_stream_verdict`, `prog_skb_verdict` and `prog_msg_verdict` take
/// the verdict of the redirect into `sock_map` at the key 0 under the
/// global `test_sockmap` and into `sock_hash` at the frame key 0 otherwise
/// (with `BPF_F_INGRESS` under the global `test_ingress` for
/// `prog_skb_verdict`); `prog_reuseport` (`sk_reuseport`) takes `SK_DROP`
/// where `bpf_sk_select_reuseport` into the same maps answers nonzero and
/// `SK_PASS` otherwise; each adds 1 to the count the lookup of the verdict
/// in `verdict_map` answers and returns the verdict.
/// `prog_tests/sockmap_listen.c` states `ASSERT_OK_PTR(skel,
/// "open_and_load")` on `test_sockmap_listen__open_and_load`: the kernel
/// loads the five programs.
const _: () = {
    static PARSER_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);
    static SOCK_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 8, 2, 0);
    static SOCK_HASH: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKHASH, 4, 8, 2, 0);
    static VERDICT_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 2, 0);

    #[inline(always)]
    fn count_verdict(verdict_map: &'static BpfMap, verdict: i32) -> u64 {
        let count =
            bpf_map_lookup_elem(verdict_map, ptr::from_ref(&verdict).cast());
        if !count.is_null() {
            store32(count, 0, load32(count, 0).wrapping_add(1));
        }
        i64::from(verdict).cast_unsigned()
    }

    #[inline(never)]
    fn prog_stream_parser(
        skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_PARSER>,
    ) -> u64 {
        let parser_map = &raw const PARSER_MAP;
        let key: u32 = 0;
        let value = bpf_map_lookup_elem(parser_map, ptr::from_ref(&key).cast());
        if !value.is_null() && load32(value, 0) != 0 {
            return i64::from(low32(load32(value, 0)).cast_signed())
                .cast_unsigned();
        }
        load32(core::ptr::from_ref(skb).cast::<u8>(), 0)
    }

    #[inline(never)]
    fn prog_stream_verdict(
        skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT>,
        test_sockmap: &bool,
    ) -> u64 {
        let sock_map = &raw const SOCK_MAP;
        let sock_hash = &raw const SOCK_HASH;
        let verdict_map = &VERDICT_MAP;
        let zero: u32 = 0;
        let verdict = if *test_sockmap {
            bpf_sk_redirect_map(
                core::ptr::from_ref(skb).cast::<u8>(),
                sock_map,
                u64::from(zero),
                0,
            )
            .cast_signed()
        } else {
            bpf_sk_redirect_hash(
                core::ptr::from_ref(skb).cast::<u8>(),
                sock_hash,
                ptr::from_ref(&zero).cast(),
                0,
            )
            .cast_signed()
        };
        count_verdict(verdict_map, low32(verdict.cast_unsigned()).cast_signed())
    }

    #[inline(never)]
    fn prog_skb_verdict(
        skb: &SkBuff<BPF_PROG_TYPE_SK_SKB>,
        test_sockmap: &bool,
        test_ingress: &bool,
    ) -> u64 {
        let sock_map = &raw const SOCK_MAP;
        let sock_hash = &raw const SOCK_HASH;
        let verdict_map = &VERDICT_MAP;
        let zero: u32 = 0;
        let flags: u64 = if *test_ingress { 1 } else { 0 };
        let verdict = if *test_sockmap {
            bpf_sk_redirect_map(
                core::ptr::from_ref(skb).cast::<u8>(),
                sock_map,
                u64::from(zero),
                flags,
            )
            .cast_signed()
        } else {
            bpf_sk_redirect_hash(
                core::ptr::from_ref(skb).cast::<u8>(),
                sock_hash,
                ptr::from_ref(&zero).cast(),
                flags,
            )
            .cast_signed()
        };
        count_verdict(verdict_map, low32(verdict.cast_unsigned()).cast_signed())
    }

    #[inline(never)]
    fn prog_msg_verdict(
        msg: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        test_sockmap: &bool,
    ) -> u64 {
        let sock_map = &raw const SOCK_MAP;
        let sock_hash = &raw const SOCK_HASH;
        let verdict_map = &VERDICT_MAP;
        let zero: u32 = 0;
        let verdict = if *test_sockmap {
            bpf_msg_redirect_map(
                core::ptr::from_ref(msg).cast::<u8>(),
                sock_map,
                u64::from(zero),
                0,
            )
            .cast_signed()
        } else {
            bpf_msg_redirect_hash(
                core::ptr::from_ref(msg).cast::<u8>(),
                sock_hash,
                ptr::from_ref(&zero).cast(),
                0,
            )
            .cast_signed()
        };
        count_verdict(verdict_map, low32(verdict.cast_unsigned()).cast_signed())
    }

    #[inline(never)]
    fn prog_reuseport(
        reuse: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT,
        >,
        test_sockmap: &bool,
    ) -> u64 {
        let sock_map = &raw const SOCK_MAP;
        let sock_hash = &raw const SOCK_HASH;
        let verdict_map = &VERDICT_MAP;
        let mut zero: u32 = 0;
        let err = if *test_sockmap {
            bpf_sk_select_reuseport(
                core::ptr::from_ref(reuse).cast::<u8>(),
                sock_map,
                ptr::from_mut(&mut zero).cast(),
                0,
            )
            .cast_signed()
        } else {
            bpf_sk_select_reuseport(
                core::ptr::from_ref(reuse).cast::<u8>(),
                sock_hash,
                ptr::from_mut(&mut zero).cast(),
                0,
            )
            .cast_signed()
        };
        let verdict: i32 = if low32(err.cast_unsigned()) != 0 {
            0
        } else {
            1
        };
        count_verdict(verdict_map, verdict)
    }

    holds!(
        prog_stream_parser,
        prog_stream_verdict,
        prog_skb_verdict,
        prog_msg_verdict,
        prog_reuseport,
        => [LinuxSafe, XDP]
    );
};

/// `progs/mptcp_sockmap.c:19` and `:39`, `mptcp_sockmap_inject` and
/// `mptcp_sockmap_redirect`: the `sockops` program returns 1 where
/// `local_port` (68) differs from the global `trace_port` or `op` from
/// `BPF_SOCK_OPS_PASSIVE_ESTABLISHED_CB` (5) or `skops->sk` (184) stands
/// null, and otherwise stores into `helper_ret` the answer of
/// `bpf_sock_map_update(skops, &sock_map, &sk_index, BPF_NOEXIST)` and
/// returns 1; the `sk_skb/stream_verdict` program returns
/// `bpf_sk_redirect_map(skb, &sock_map, redirect_idx, 0)`.
/// `prog_tests/mptcp.c` states `ASSERT_OK_PTR(skel,
/// "mptcp_sockmap__open_and_load")`: the kernel loads the two programs.
const _: () = {
    static SOCK_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 4, 100, 0);

    #[inline(never)]
    fn mptcp_sockmap_inject(
        skops: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
        sk_index: &i32,
        trace_port: &i32,
        helper_ret: &mut i32,
    ) -> u64 {
        let sock_map = &raw const SOCK_MAP;
        let ctx = core::ptr::from_ref(skops).cast::<u8>();
        if load32(ctx, 68) != u64::from(trace_port.cast_unsigned())
            || load32(ctx, 0) != 5
        {
            return bounded(1, 0, 1);
        }
        let sk = kernel_pointer::<Socket>(load64(ctx, 184));
        if sk.is_null() {
            return bounded(1, 0, 1);
        }
        *helper_ret = low32(
            bpf_sock_map_update(
                ctx,
                sock_map,
                ptr::from_ref(sk_index).cast(),
                1,
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn mptcp_sockmap_redirect(
        skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT>,
        redirect_idx: &i32,
    ) -> u64 {
        let sock_map = &raw const SOCK_MAP;
        bpf_sk_redirect_map(
            core::ptr::from_ref(skb).cast::<u8>(),
            sock_map,
            u64::from(redirect_idx.cast_unsigned()),
            0,
        )
        .cast_signed()
        .cast_unsigned()
    }

    holds!(mptcp_sockmap_redirect => [LinuxSafe, XDP]);
    pending!(mptcp_sockmap_inject => [LinuxSafe, XDP]);
};

/// `progs/bench_sockmap_prog.c:25` to `:62`: `prog_skb_parser` returns the
/// global `pkt_size`; `prog_skb_verdict` takes the answer of
/// `bpf_sk_redirect_map(skb, &sock_map_rx, one, verdict_dir)`, adds 1 to
/// `dropped` at `SK_DROP`, adds `skb->len` to `process_byte` with
/// `__sync_fetch_and_add` and returns the answer; `prog_skb_pass` adds
/// `skb->len` and returns `SK_PASS`; `prog_skmsg_verdict` adds `msg->size`
/// (68) and returns `bpf_msg_redirect_map(msg, &sock_map_tx, one,
/// verdict_dir)`; `prog_skmsg_pass` adds `msg->size` and returns `SK_PASS`.
/// `benchs/bench_sockmap.c` ends the run with "error loading skel\n" where
/// `bench_sockmap_prog__open_and_load` answers null: the kernel loads the
/// five programs.
const _: () = {
    static SOCK_MAP_RX: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 4, 20, 0);
    static SOCK_MAP_TX: BpfMap = BpfMap::new(BPF_MAP_TYPE_SOCKMAP, 4, 4, 20, 0);

    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    #[inline(always)]
    fn add(process_byte: &mut i64, len: u64) {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicI64::from_ptr(ptr::from_mut(process_byte)) }
            .fetch_add(len.cast_signed(), Relaxed);
    }

    #[inline(never)]
    fn prog_skb_parser(
        _skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_PARSER>,
        pkt_size: &i32,
    ) -> u64 {
        i64::from(*pkt_size).cast_unsigned()
    }

    #[inline(never)]
    fn prog_skb_verdict(
        skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT>,
        verdict_dir: &i32,
        dropped: &mut i32,
        process_byte: &mut i64,
    ) -> u64 {
        let sock_map_rx = &raw const SOCK_MAP_RX;
        let one: i32 = 1;
        let ret = low32(
            bpf_sk_redirect_map(
                core::ptr::from_ref(skb).cast::<u8>(),
                sock_map_rx,
                u64::from(one.cast_unsigned()),
                i64::from(*verdict_dir).cast_unsigned(),
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        if ret == 0 {
            *dropped = dropped.wrapping_add(1);
        }
        add(
            process_byte,
            load32(core::ptr::from_ref(skb).cast::<u8>(), 0),
        );
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn prog_skb_pass(
        skb: &SkBuff<BPF_PROG_TYPE_SK_SKB, BPF_SK_SKB_STREAM_VERDICT>,
        process_byte: &mut i64,
    ) -> u64 {
        add(
            process_byte,
            load32(core::ptr::from_ref(skb).cast::<u8>(), 0),
        );
        1
    }

    #[inline(never)]
    fn prog_skmsg_verdict(
        msg: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        verdict_dir: &i32,
        process_byte: &mut i64,
    ) -> u64 {
        let sock_map_tx = &raw const SOCK_MAP_TX;
        let one: i32 = 1;
        add(
            process_byte,
            load32(core::ptr::from_ref(msg).cast::<u8>(), 68),
        );
        bpf_msg_redirect_map(
            core::ptr::from_ref(msg).cast::<u8>(),
            sock_map_tx,
            u64::from(one.cast_unsigned()),
            i64::from(*verdict_dir).cast_unsigned(),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn prog_skmsg_pass(
        msg: &SkMsgMd<BPF_PROG_TYPE_SK_MSG, BPF_SK_MSG_VERDICT>,
        process_byte: &mut i64,
    ) -> u64 {
        add(
            process_byte,
            load32(core::ptr::from_ref(msg).cast::<u8>(), 68),
        );
        1
    }

    holds!(
        prog_skb_parser,
        prog_skb_verdict,
        prog_skb_pass,
        prog_skmsg_verdict,
        prog_skmsg_pass,
        => [LinuxSafe, XDP]
    );
};
