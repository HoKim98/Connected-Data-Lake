//! Null pointers: the pointers the kernel holds as null or valid (the
//! answers of lookups, of `bpf_sk_fullsock`, of `bpf_rdonly_cast`, the
//! nullable arguments of BTF tracepoints and kfuncs), the comparisons that
//! prove them valid (with zero, with a valid pointer of the same kind, on
//! 64 bits), the comparisons that prove nothing (with a pointer of another
//! kind, with a pointer moved by an unbounded offset, on 32 bits, with a
//! scalar the kernel holds imprecise), and the loads through them.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_jeq_infer_not_null.c`: "jne/jeq infer not null,
//!   PTR_TO_SOCKET_OR_NULL -> PTR_TO_SOCKET for JNE false branch", "...
//!   PTR_TO_SOCKET_OR_NULL unchanged for JNE true branch", "...
//!   PTR_TO_SOCKET_OR_NULL -> PTR_TO_SOCKET for JEQ true branch", "...
//!   PTR_TO_SOCKET_OR_NULL unchanged for JEQ false branch", "...
//!   PTR_TO_MAP_VALUE_OR_NULL -> PTR_TO_MAP_VALUE", each under the name of its
//!   function, and `jeq_reg_reg_null_check`, `jne_reg_reg_null_check`,
//!   `untrusted_mem_does_not_infer_map_value_non_null`,
//!   `unbounded_offset_does_not_infer_map_value_non_null`,
//!   `bounded_offset_infers_map_value_non_null`, `jmp32_ptr_vs_zero_jne`,
//!   `imprecise_zero_does_not_infer_map_value_non_null`.
//! - `progs/jeq_infer_not_null_fail.c`: `jeq_infer_not_null_ptr_to_btfid`.
//! - `progs/raw_tp_null_fail.c`:
//!   `test_raw_tp_null_bpf_testmod_test_raw_tp_null_arg_1`,
//!   `test_raw_tp_null_sched_pi_setprio_arg_2`,
//!   `test_raw_tp_signal_generate_info_scalar`,
//!   `test_tp_btf_signal_generate_info_scalar`,
//!   `test_tp_btf_signal_generate_info_no_deref`,
//!   `test_tp_btf_signal_deliver_info_no_deref`,
//!   `test_raw_tp_null_sched_process_wait_arg_1`,
//!   `test_raw_tp_null_sched_process_wait_arg_1_checked`.
//! - `progs/test_tp_btf_nullable.c`: `handle_tp_btf_nullable_bare1`,
//!   `handle_tp_btf_nullable_bare2`.
//! - `progs/test_kfunc_param_nullable.c`: `kfunc_dynptr_nullable_test1`,
//!   `kfunc_dynptr_nullable_test2`, `kfunc_dynptr_nullable_test3`.
//! - `progs/raw_tp_null.c`, with the verdict `prog_tests/raw_tp_null.c` states
//!   on `raw_tp_null__open_and_load`: `test_raw_tp_null`.
//!
//! A program that compares two lookup answers, or a lookup answer with a
//! pointer of another kind or a scalar, reads each lookup as the foreign
//! [`bpf_map_lookup_elem`] on the map and the key the program writes. A
//! pointer argument of a BTF tracepoint reads as a raw pointer argument of
//! the body, null or the kernel object where the kernel holds it nullable,
//! and an argument the kernel types as a scalar (the `info` of
//! `signal_generate` and `signal_deliver`) reads as a `u64` argument.

use core::{mem::MaybeUninit, ptr};

use super::*;

/// `progs/verifier_jeq_infer_not_null.c:23` to `:144`, the four
/// `PTR_TO_SOCKET_OR_NULL` programs: a `cgroup/skb` program takes `r6 =
/// skb->sk` past its null check and holds `r7 = bpf_sk_fullsock(r6)` and `r0
/// = bpf_sk_fullsock(r6)`; past `if r0 == 0` it loads 4 bytes at
/// `offsetof(struct bpf_sock, type)` (8) through `r7` where `r0 == r7`, or
/// past `if r0 != 0` where `r0 != r7`, and returns 0. `__success
/// __failure_unpriv __msg_unpriv("R7 pointer comparison") __retval(0)` for
/// the JNE false and JEQ true branches, and `__failure __msg("R7 invalid mem
/// access 'sock_or_null'") __failure_unpriv __msg_unpriv("R7 pointer
/// comparison")` for the JNE true and JEQ false branches: the kernel ends the
/// four loads for the unprivileged loader, which compares no pointers, and
/// the second and the fourth for the privileged loader too.
///
/// The unprivileged loader reads as `socket_for_jne_false_branch_unprivileged`,
/// `unchanged_for_jne_true_branch_unprivileged`,
/// `socket_for_jeq_true_branch_unprivileged` and
/// `unchanged_for_jeq_false_branch_unprivileged`: the kernel ends the loads for
/// it.
const _: () = {
    #[inline(never)]
    fn socket_for_jne_false_branch(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        sk: *const SockCommon,
    ) -> u64 {
        let r6 = sk.cast::<u8>();
        if r6.is_null() {
            return bounded(0, 0, 1);
        }
        let r1 = r6;
        let r7 = bpf_sk_fullsock(r1.cast());
        let r1 = r6;
        let r0 = bpf_sk_fullsock(r1.cast());
        if !r0.is_null() && r0 == r7 {
            let _r0 = load32(r7.cast(), 8);
        }
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn socket_for_jne_false_branch_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        sk: *const SockCommon,
    ) -> u64 {
        unprivileged();
        let r6 = sk.cast::<u8>();
        if r6.is_null() {
            return bounded(0, 0, 1);
        }
        let r1 = r6;
        let r7 = bpf_sk_fullsock(r1.cast());
        let r1 = r6;
        let r0 = bpf_sk_fullsock(r1.cast());
        if !r0.is_null() && r0 == r7 {
            let _r0 = load32(r7.cast(), 8);
        }
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn unchanged_for_jne_true_branch(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        sk: *const SockCommon,
    ) -> u64 {
        let r6 = sk.cast::<u8>();
        if r6.is_null() {
            return bounded(0, 0, 1);
        }
        let r1 = r6;
        let r7 = bpf_sk_fullsock(r1.cast());
        let r1 = r6;
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() && r0 != r7 {
            let _r0 = load32(r7.cast(), 8);
        }
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn unchanged_for_jne_true_branch_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        sk: *const SockCommon,
    ) -> u64 {
        unprivileged();
        let r6 = sk.cast::<u8>();
        if r6.is_null() {
            return bounded(0, 0, 1);
        }
        let r1 = r6;
        let r7 = bpf_sk_fullsock(r1.cast());
        let r1 = r6;
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() && r0 != r7 {
            let _r0 = load32(r7.cast(), 8);
        }
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn socket_for_jeq_true_branch(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        sk: *const SockCommon,
    ) -> u64 {
        let r6 = sk.cast::<u8>();
        if r6.is_null() {
            return bounded(0, 0, 1);
        }
        let r1 = r6;
        let r7 = bpf_sk_fullsock(r1.cast());
        let r1 = r6;
        let r0 = bpf_sk_fullsock(r1.cast());
        if !r0.is_null() && r0 == r7 {
            let _r0 = load32(r7.cast(), 8);
        }
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn socket_for_jeq_true_branch_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        sk: *const SockCommon,
    ) -> u64 {
        unprivileged();
        let r6 = sk.cast::<u8>();
        if r6.is_null() {
            return bounded(0, 0, 1);
        }
        let r1 = r6;
        let r7 = bpf_sk_fullsock(r1.cast());
        let r1 = r6;
        let r0 = bpf_sk_fullsock(r1.cast());
        if !r0.is_null() && r0 == r7 {
            let _r0 = load32(r7.cast(), 8);
        }
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn unchanged_for_jeq_false_branch(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        sk: *const SockCommon,
    ) -> u64 {
        let r6 = sk.cast::<u8>();
        if r6.is_null() {
            return bounded(0, 0, 1);
        }
        let r1 = r6;
        let r7 = bpf_sk_fullsock(r1.cast());
        let r1 = r6;
        let r0 = bpf_sk_fullsock(r1.cast());
        if !r0.is_null() && r0 != r7 {
            let _r0 = load32(r7.cast(), 8);
        }
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn unchanged_for_jeq_false_branch_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        sk: *const SockCommon,
    ) -> u64 {
        unprivileged();
        let r6 = sk.cast::<u8>();
        if r6.is_null() {
            return bounded(0, 0, 1);
        }
        let r1 = r6;
        let r7 = bpf_sk_fullsock(r1.cast());
        let r1 = r6;
        let r0 = bpf_sk_fullsock(r1.cast());
        if !r0.is_null() && r0 != r7 {
            let _r0 = load32(r7.cast(), 8);
        }
        bounded(0, 0, 1)
    }

    pending!(
        socket_for_jne_false_branch,
        socket_for_jeq_true_branch,
        => [LinuxSafe, XDP]
    );
    breaks!(
        socket_for_jne_false_branch_unprivileged,
        unchanged_for_jne_true_branch,
        unchanged_for_jne_true_branch_unprivileged,
        socket_for_jeq_true_branch_unprivileged,
        unchanged_for_jeq_false_branch,
        unchanged_for_jeq_false_branch_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_jeq_infer_not_null.c:146` to `:229`, "jne/jeq infer not
/// null, PTR_TO_MAP_VALUE_OR_NULL -> PTR_TO_MAP_VALUE",
/// `jeq_reg_reg_null_check` and `jne_reg_reg_null_check`: an XDP program
/// looks the key 0 of `r10 - 8` up twice in `map_xskmap` and loads 4 bytes
/// at `offsetof(struct bpf_xdp_sock, queue_id)` (0) through the second
/// answer where the first stands non-null and equal to it; and loads 4
/// bytes through the answer of one lookup past `if r0 == r1` (or `if r0 !=
/// r1`) on `r1 = 0`. `__success __retval(0)`, and `__success __log_level(2)`
/// with `__msg("r0 = *(u32 *)(r0 +0)") __msg("from 7 to 9")` (twice): the
/// kernel loads the three programs.
const _: () = {
    static MAP_XSKMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_XSKMAP, 4, 4, 1, 0);

    #[inline(never)]
    fn null_ptr_to_map_value(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let map_xskmap = &raw const MAP_XSKMAP;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r1: u64 = 0;
        store32(r10, -8, r1);
        let mut r9 = r10;
        r9 = r9.wrapping_offset(-8);
        let r8 = map_xskmap;
        let r6 = bpf_map_lookup_elem(r8, r9).cast::<XdpSock>();
        let r7 = bpf_map_lookup_elem(r8, r9).cast::<XdpSock>();
        if !r6.is_null() && r6 == r7 {
            let _r0 = load32(r7.cast(), 0);
        }
        0
    }

    #[inline(never)]
    fn jeq_reg_reg_null_check(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let map_xskmap = &raw const MAP_XSKMAP;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -8, 0);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r0 = bpf_map_lookup_elem(map_xskmap, r2).cast::<XdpSock>();
        let r1: u64 = 0;
        if address(r0) != r1 {
            let _r0 = load32(r0.cast(), 0);
        }
        0
    }

    #[inline(never)]
    fn jne_reg_reg_null_check(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
    ) -> u64 {
        let map_xskmap = &raw const MAP_XSKMAP;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store32(r10, -8, 0);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r0 = bpf_map_lookup_elem(map_xskmap, r2).cast::<XdpSock>();
        let r1: u64 = 0;
        if address(r0) != r1 {
            let _r0 = load32(r0.cast(), 0);
        }
        0
    }

    pending!(
        null_ptr_to_map_value,
        jeq_reg_reg_null_check,
        jne_reg_reg_null_check,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_jeq_infer_not_null.c:231` to `:376`,
/// `untrusted_mem_does_not_infer_map_value_non_null`,
/// `unbounded_offset_does_not_infer_map_value_non_null`,
/// `bounded_offset_infers_map_value_non_null`, `jmp32_ptr_vs_zero_jne` and
/// `imprecise_zero_does_not_infer_map_value_non_null`: the answer of a
/// lookup of the key 0 of `r10 - 8` in `map_hash` (an `int` hash) compared
/// with `r6 = bpf_rdonly_cast(0, 0)` and loaded where they match; the
/// answer `r7` of a lookup of the key 1 compared with the answer `r6` of the
/// key 0 moved by `(r7 - r6) << 1 >> 1` (or by `(r7 - r6) & 3`) and loaded
/// where they match; the answer past its null check loaded at offset 32
/// where `if w0 != 0` falls through; and the answer compared with `r6`, 1
/// where `bpf_get_prandom_u32()` answers 0 and 0 otherwise, and loaded where
/// they differ. `SEC("raw_tp") __failure __msg("error: invalid dereference
/// of R0 (a nullable map value pointer)")`, `__failure __msg("error: invalid
/// dereference of R7 (a nullable map value pointer)")`, `__success`,
/// `__failure __msg("invalid access to map value, value_size=4 off=32
/// size=4")` and `__failure __flag(BPF_F_TEST_STATE_FREQ) __msg("error:
/// invalid dereference of R0 (a nullable map value pointer)")`: the kernel
/// loads the third program and ends the other four.
const _: () = {
    static MAP_HASH: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 1, 0);

    #[inline(never)]
    fn untrusted_mem_does_not_infer_map_value_non_null(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let map_hash = &raw const MAP_HASH;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r6 = bpf_rdonly_cast(ptr::null(), 0);
        store64(r10, -8, 0);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r0 = bpf_map_lookup_elem(map_hash, r2);
        if r6 == r0.cast_const() {
            let _r0 = load32(r0, 0);
        }
        0
    }

    #[inline(never)]
    fn unbounded_offset_does_not_infer_map_value_non_null(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_hash = &raw const MAP_HASH;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r0 = bpf_map_lookup_elem(map_hash, r2);
        if r0.is_null() {
            return 0;
        }
        let mut r6 = r0;
        store64(r10, -8, 1);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r7 = bpf_map_lookup_elem(map_hash, r2);
        let mut r8 = address(r7);
        r8 = r8.wrapping_sub(address(r6));
        r8 <<= 1;
        r8 >>= 1;
        r6 = r6.wrapping_add(offset(r8));
        if r7 == r6 {
            let _r0 = load8(r7, 0);
        }
        0
    }

    #[inline(never)]
    fn bounded_offset_infers_map_value_non_null(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_hash = &raw const MAP_HASH;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r0 = bpf_map_lookup_elem(map_hash, r2);
        if r0.is_null() {
            return 0;
        }
        let mut r6 = r0;
        store64(r10, -8, 1);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r7 = bpf_map_lookup_elem(map_hash, r2);
        let mut r8 = address(r7);
        r8 = r8.wrapping_sub(address(r6));
        r8 &= 3;
        r6 = r6.wrapping_add(offset(r8));
        if r7 == r6 {
            let _r0 = load8(r7, 0);
        }
        0
    }

    #[inline(never)]
    fn jmp32_ptr_vs_zero_jne(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_hash = &raw const MAP_HASH;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        store64(r10, -8, 0);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r0 = bpf_map_lookup_elem(map_hash, r2);
        if r0.is_null() {
            return 0;
        }
        if low32(address(r0)) == 0 {
            let _r0 = load32(r0, 32);
        }
        0
    }

    #[inline(never)]
    fn imprecise_zero_does_not_infer_map_value_non_null(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u64,
    ) -> u64 {
        let map_hash = &raw const MAP_HASH;
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r0 = random;
        let mut r6: u64 = 1;
        if r0 != 0 {
            r6 = 0;
        }
        store64(r10, -8, 0);
        let mut r2 = r10;
        r2 = r2.wrapping_offset(-8);
        let r0 = bpf_map_lookup_elem(map_hash, r2);
        if address(r0) != r6 {
            let _r0 = load8(r0, 0);
        }
        0
    }

    pending!(bounded_offset_infers_map_value_non_null => [LinuxSafe, XDP]);
    breaks!(
        untrusted_mem_does_not_infer_map_value_non_null,
        unbounded_offset_does_not_infer_map_value_non_null,
        jmp32_ptr_vs_zero_jne,
        imprecise_zero_does_not_infer_map_value_non_null,
        => [LinuxSafe, XDP]
    );
};

/// `progs/jeq_infer_not_null_fail.c:19`, `jeq_infer_not_null_ptr_to_btfid`:
/// a `raw_tp` program loads `inner_map_meta` of `struct bpf_map` through the
/// map pointer of `m_hash` (a `u64` hash), looks the key 0 up in the map and
/// loads 8 bytes through the answer `r8` where it equals the loaded `r9`.
/// `__failure __msg("R8 invalid mem access 'map_value_or_null")`: the kernel
/// ends the load, a comparison with a kernel pointer proving nothing.
const _: () = {
    static M_HASH: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1, 0);

    #[inline(never)]
    fn jeq_infer_not_null_ptr_to_btfid(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        inner_map_meta: *const u8,
    ) -> u64 {
        let m_hash = &raw const M_HASH;
        let key = 0_u64;
        let mut ret: u64 = 0;
        let val = bpf_map_lookup_elem(m_hash, ptr::from_ref(&key).cast());
        let r8 = val;
        let r9 = inner_map_meta;
        if r8.cast_const() == r9 {
            ret = load64(r8, 0);
        }
        ret
    }

    breaks!(jeq_infer_not_null_ptr_to_btfid => [LinuxSafe, XDP]);
};

/// `progs/raw_tp_null_fail.c:9` to `:79`, the arguments of tracepoints: the
/// first argument of `bpf_testmod_test_raw_tp_null_tp` and the second of
/// `sched_pi_setprio` (`pi_task`), both nullable, loaded through with no
/// null check; `info`, the second argument of `signal_generate`, compared
/// with 1 in a `raw_tp` and a `tp_btf` program, and loaded through past `if
/// r1 == 0`, as is the second argument of `signal_deliver` with no check,
/// the kernel typing both as scalars; and the nullable first argument of
/// `sched_process_wait` loaded through with no null check and past one.
/// `__failure __msg("R1 invalid mem access 'trusted_ptr_or_null_'")`
/// (twice), `__success` (twice), `__failure __msg("R1 invalid mem access
/// 'scalar'")` (twice), `__failure __msg("R1 invalid mem access
/// 'trusted_ptr_or_null_'")` and `__success`: the kernel loads the third,
/// the fourth and the eighth program and ends the other five.
const _: () = {
    #[inline(never)]
    fn test_raw_tp_null_bpf_testmod_test_raw_tp_null_arg_1(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let arg0 = nullable_argument::<kernel::SkBuff>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .map_or(ptr::null(), Trusted::as_ptr)
        .cast::<u8>();
        let r1 = arg0;
        let _r1 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn test_raw_tp_null_sched_pi_setprio_arg_2(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        pi_task: *const u8,
    ) -> u64 {
        let r1 = pi_task;
        let _r1 = load64(r1, 0);
        0
    }

    #[inline(never)]
    fn test_raw_tp_signal_generate_info_scalar(
        _context: &BpfRawTracepointArgs<5, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        info: u64,
    ) -> u64 {
        let r1 = info;
        'l2: {
            if r1 != 1 {
                break 'l2;
            }
        }
        0
    }

    #[inline(never)]
    fn test_tp_btf_signal_generate_info_scalar(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        info: u64,
    ) -> u64 {
        let r1 = info;
        'l2: {
            if r1 != 1 {
                break 'l2;
            }
        }
        0
    }

    #[inline(never)]
    fn test_tp_btf_signal_generate_info_no_deref(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        info: u64,
    ) -> u64 {
        let r1 = info;
        if r1 != 0 {
            let _r1 = ended();
        }
        0
    }

    #[inline(never)]
    fn test_tp_btf_signal_deliver_info_no_deref(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        info: u64,
    ) -> u64 {
        let _r1 = info;
        ended()
    }

    #[inline(never)]
    fn test_raw_tp_null_sched_process_wait_arg_1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        pid: *const u8,
    ) -> u64 {
        let r1 = pid;
        let _r1 = load32(r1, 0);
        0
    }

    #[inline(never)]
    fn test_raw_tp_null_sched_process_wait_arg_1_checked(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let r1 = nullable_argument::<kernel::Pid>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        if let Some(r1) = r1 {
            let _r1 = r1.count;
        }
        0
    }

    holds!(
        test_raw_tp_signal_generate_info_scalar,
        test_tp_btf_signal_generate_info_scalar,
        => [LinuxSafe, XDP]
    );
    pending!(
        test_raw_tp_null_sched_process_wait_arg_1_checked,
        => [LinuxSafe, XDP]
    );
    breaks!(
        test_raw_tp_null_bpf_testmod_test_raw_tp_null_arg_1,
        test_raw_tp_null_sched_pi_setprio_arg_2,
        test_tp_btf_signal_generate_info_no_deref,
        test_tp_btf_signal_deliver_info_no_deref,
        test_raw_tp_null_sched_process_wait_arg_1,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_tp_btf_nullable.c:7` and `:14`, `handle_tp_btf_nullable_bare1`
/// and `handle_tp_btf_nullable_bare2`: a `tp_btf` program returns `len` (at
/// 16 of `struct bpf_testmod_test_read_ctx`: `buf` 0, `off` 8, `len` 16) of
/// its nullable argument with no null check, and past `if (nullable_ctx)`,
/// returning 0 otherwise. `__failure __msg("R1 invalid mem access
/// 'trusted_ptr_or_null_'")`, and the success the loader takes by default:
/// the kernel ends the first load and loads the second.
const _: () = {
    #[inline(never)]
    fn handle_tp_btf_nullable_bare1(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let nullable_ctx = nullable_argument::<kernel::BpfTestmodTestReadCtx>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .map_or(ptr::null(), Trusted::as_ptr)
        .cast::<u8>();
        load64(nullable_ctx, 16)
    }

    #[inline(never)]
    fn handle_tp_btf_nullable_bare2(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let nullable_ctx = nullable_argument::<kernel::BpfTestmodTestReadCtx>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        if let Some(nullable_ctx) = nullable_ctx {
            return nullable_ctx.len;
        }
        0
    }

    pending!(handle_tp_btf_nullable_bare2 => [LinuxSafe, XDP]);
    breaks!(handle_tp_btf_nullable_bare1 => [LinuxSafe, XDP]);
};

/// `progs/test_kfunc_param_nullable.c:8` to `:40`,
/// `kfunc_dynptr_nullable_test1` to `kfunc_dynptr_nullable_test3`: a `tc`
/// program initializes a dynptr over its packet and hands it to
/// `bpf_kfunc_dynptr_test(&data, NULL)`, `bpf_kfunc_dynptr_test(&data,
/// &data)` and `bpf_kfunc_dynptr_test(NULL, &data)`. The success the loader
/// takes by default (twice) and `__failure __msg("Possibly NULL pointer
/// passed to trusted R1")`: the kernel loads the first two programs and ends
/// the third.
const _: () = {
    #[inline(never)]
    fn kfunc_dynptr_nullable_test1(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut data = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, data.as_mut_ptr().cast());
        bpf_kfunc_dynptr_test(data.as_mut_ptr().cast(), ptr::null_mut());
        0
    }

    #[inline(never)]
    fn kfunc_dynptr_nullable_test2(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut data = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, data.as_mut_ptr().cast());
        let data = data.as_mut_ptr().cast();
        bpf_kfunc_dynptr_test(data, data);
        0
    }

    #[inline(never)]
    fn kfunc_dynptr_nullable_test3(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let skb = ptr::from_ref(skb).cast::<u8>();
        let mut data = MaybeUninit::<[u8; 16]>::uninit();
        bpf_dynptr_from_skb(skb, 0, data.as_mut_ptr().cast());
        bpf_kfunc_dynptr_test(ptr::null_mut(), data.as_mut_ptr().cast());
        0
    }

    pending!(
        kfunc_dynptr_nullable_test1,
        kfunc_dynptr_nullable_test2,
        => [LinuxSafe, XDP]
    );
    breaks!(kfunc_dynptr_nullable_test3 => [LinuxSafe, XDP]);
};

/// `progs/raw_tp_null.c:7` to `:31`, `test_raw_tp_null`
/// (`tp_btf/bpf_testmod_test_raw_tp_null_tp`): for the current task whose
/// `pid` equals the `.bss` global `tid`, the inline assembly `%[i] += 1; if
/// %[ctx] != 0 goto +1; %[i] += 2;` adds 1 to the global `i`, and 2 more
/// where the first argument `skb`, which the kernel types as nullable for a
/// tracepoint of a module, reads null. `prog_tests/raw_tp_null.c` states
/// `ASSERT_OK_PTR(skel, "raw_tp_null__open_and_load")`: the kernel loads the
/// program, walking both sides of the comparison.
const _: () = {
    #[inline(never)]
    fn test_raw_tp_null(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        tid: &i32,
        i: &mut i32,
    ) -> u64 {
        let skb = nullable_argument::<kernel::SkBuff>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .map_or(ptr::null(), Trusted::as_ptr);
        let task = bpf_get_current_task_btf();
        if task.pid != *tid {
            return 0;
        }
        let mut r = (*i).wrapping_add(1);
        if skb.is_null() {
            r = r.wrapping_add(2);
        }
        *i = r;
        0
    }

    holds!(test_raw_tp_null => [LinuxSafe, XDP]);
};
