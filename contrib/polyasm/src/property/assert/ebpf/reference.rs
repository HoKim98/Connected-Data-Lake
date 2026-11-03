//! References: the sockets, keys, ring buffer records and kernel objects a
//! program acquires through a helper or a kfunc, which the kernel requires
//! it to release once on every path, before a tail call and before a legacy
//! packet load, through the unmoved and non-null pointer of the
//! acquisition; and the pointers derived from a reference, which the
//! release ends with it.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_ref_tracking.c`: the tail call targets `dummy_prog_42_tc`,
//!   `dummy_prog_24_tc` and `dummy_prog_loop1_tc` (`__auxiliary`), and
//!   "reference tracking: leak potential reference", "... leak potential
//!   reference to sock_common", "... leak potential reference on stack", "...
//!   leak potential reference on stack 2", "... zero potential reference", "...
//!   zero potential reference to sock_common", "... copy and zero potential
//!   references", "... acquire/release user key reference", "...
//!   acquire/release system key reference", "... release user key reference
//!   without check", "... release system key reference without check", "...
//!   release with NULL key pointer", "... leak potential reference to user
//!   key", "... leak potential reference to system key", "... release reference
//!   without check", "... release reference to sock_common without check", "...
//!   release reference", "... release reference to sock_common", "... release
//!   reference 2", "... release reference twice", "... release reference twice
//!   inside branch", "... alloc, check, free in one subbranch", "... alloc,
//!   check, free in both subbranches", "reference tracking in call: free
//!   reference in subprog", "... free reference in subprog and outside", "...
//!   alloc & leak reference in subprog", "... alloc in subprog, release
//!   outside", "... sk_ptr leak into caller stack", "... sk_ptr spill into
//!   caller stack", "reference tracking: allow LD_ABS", "... forbid LD_ABS
//!   while holding reference", "... allow LD_IND", "... forbid LD_IND while
//!   holding reference", "... check reference or tail call", "... release
//!   reference then tail call", "... leak possible reference over tail call",
//!   "... leak checked reference over tail call", "... mangle and release
//!   sock_or_null", "... mangle and release sock", "... access member", "...
//!   write to member", "... invalid 64-bit access of member", "... access after
//!   release", "... direct access for lookup", "... use ptr from bpf_tcp_sock()
//!   after release", "... use ptr from bpf_sk_fullsock() after release", "...
//!   use ptr from bpf_sk_fullsock(tp) after release", "... use sk after
//!   bpf_sk_release(tp)", "... use ptr from bpf_get_listener_sock() after
//!   bpf_sk_release(sk)", "... bpf_sk_release(listen_sk)", "... tp->snd_cwnd
//!   after bpf_sk_fullsock(sk) and bpf_tcp_sock(sk)", "... branch tracking
//!   valid pointer null comparison", "... branch tracking valid pointer value
//!   comparison", "... bpf_sk_release(btf_tcp_sock)", "... use ptr from
//!   bpf_skc_to_tcp_sock() after release", "... try to leak released ptr reg",
//!   each under the name of its function.
//! - `progs/nested_acquire.c`: `test_nested_acquire_nonzero`,
//!   `test_nested_acquire_zero`.
//! - `progs/cb_refs.c`, with the verdicts and log lines of the `cb_refs_tests`
//!   table of `prog_tests/cb_refs.c`: `underflow_prog`, `leak_prog`,
//!   `nested_cb`, `non_cb_transfer_ref`.
//! - `progs/test_sk_lookup_kern.c`, with the verdicts
//!   `prog_tests/reference_tracking.c` states on each program alone:
//!   `sk_lookup_success`, `sk_lookup_success_simple`, `err_use_after_free`,
//!   `err_modify_sk_pointer`, `err_modify_sk_or_null_pointer`,
//!   `err_no_release`, `err_release_twice`, `err_release_unchecked`,
//!   `err_no_release_subcall`.
//!
//! The context of a `tc` program reads as the reference to its `struct
//! __sk_buff`, which the `BPF_SK_LOOKUP` helper and every local function take
//! as the typed pointer `*const SkBuff<BPF_PROG_TYPE_SCHED_CLS>`, its packet
//! as the slice the caller passes, and `struct bpf_sock_tuple` as its 36
//! bytes.

use core::ptr;

use super::*;

/// `BPF_SK_LOOKUP(func)` of `progs/verifier_ref_tracking.c`: `struct
/// bpf_sock_tuple tuple = {}` writes `r2 = 0` as 4 bytes at `r10 - 8` and as
/// 8 bytes at `r10 - 16` to `r10 - 48`, and `sk = func(ctx, &tuple, sizeof
/// tuple, 0, 0)` takes the 36 bytes of the tuple at `r10 - 48`, `func`
/// [`bpf_sk_lookup_tcp`] where `common` stands false and
/// [`bpf_skc_lookup_tcp`] where it stands true.
#[inline(always)]
fn sk_lookup(
    context: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    r10: *mut u8,
    common: bool,
) -> *const u8 {
    let context = context.cast::<u8>();
    let r2: u64 = 0;
    store32(r10, -8, r2);
    store64(r10, -16, r2);
    store64(r10, -24, r2);
    store64(r10, -32, r2);
    store64(r10, -40, r2);
    store64(r10, -48, r2);
    let r2 = r10.wrapping_offset(-48);
    let r3: u32 = 36;
    let r4: u64 = 0;
    let r5: u64 = 0;
    if common {
        (bpf_skc_lookup_tcp(context, r2, u64::from(r3), r4, r5)).cast()
    } else {
        (bpf_sk_lookup_tcp(context, r2, u64::from(r3), r4, r5)).cast()
    }
}

/// `progs/verifier_ref_tracking.c:80` to `:106`, `dummy_prog_42_tc`,
/// `dummy_prog_24_tc` and `dummy_prog_loop1_tc`: the slots 0, 2 and 1 of
/// `map_prog1_tc`, returning 42, 24, and 41 past a tail call of slot 1 of
/// the map, itself. `SEC("tc") __auxiliary`: the loader loads the three
/// programs as the targets of the tail calls of the tests below.
const _: () = {
    static MAP_PROG1_TC: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 4, 0);

    #[inline(never)]
    fn dummy_prog_42_tc(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        42
    }

    #[inline(never)]
    fn dummy_prog_24_tc(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        24
    }

    #[inline(never)]
    fn dummy_prog_loop1_tc(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let map_prog1_tc = &raw const MAP_PROG1_TC;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r3: u64 = 1;
        bpf_tail_call(context, map_prog1_tc, u64::from(low32(r3)));
        41
    }

    holds!(
        dummy_prog_42_tc,
        dummy_prog_24_tc,
        dummy_prog_loop1_tc,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ref_tracking.c:108` to `:222`, the leaks of a lookup:
/// the answer of `bpf_sk_lookup_tcp` (or `bpf_skc_lookup_tcp`) kept in `r6`
/// at `exit`, stored at `r10 - 8` (then overwritten by 0), overwritten by `r0
/// = 0`, and copied to `r7` before both are overwritten by 0. `SEC("tc")
/// __failure __msg("Unreleased reference")` (seven times): the kernel ends
/// the seven loads.
const _: () = {
    #[inline(never)]
    fn reference_tracking_leak_potential_reference(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let _r6 = r0;
        address(r0)
    }

    #[inline(never)]
    fn potential_reference_to_sock_common_1(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, true);
        let _r6 = r0;
        address(r0)
    }

    #[inline(never)]
    fn leak_potential_reference_on_stack(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        store64(r4, 0, address(r0));
        0
    }

    #[inline(never)]
    fn potential_reference_on_stack_2(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        store64(r4, 0, address(r0));
        let r0: u64 = 0;
        let r1: u64 = 0;
        store64(r4, 0, r1);
        r0
    }

    #[inline(never)]
    fn reference_tracking_zero_potential_reference(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let _r0 = sk_lookup(context.cast(), r10, false);
        0
    }

    #[inline(never)]
    fn potential_reference_to_sock_common_2(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let _r0 = sk_lookup(context.cast(), r10, true);
        0
    }

    #[inline(never)]
    fn copy_and_zero_potential_references(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let _r7 = r0;
        let _r7: u64 = 0;
        0
    }

    breaks!(
        reference_tracking_leak_potential_reference,
        potential_reference_to_sock_common_1,
        leak_potential_reference_on_stack,
        potential_reference_on_stack_2,
        reference_tracking_zero_potential_reference,
        potential_reference_to_sock_common_2,
        copy_and_zero_potential_references,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ref_tracking.c:225` to `:343`, the keys of an
/// `lsm.s/bpf` program: `bpf_lookup_user_key(-3, 0)` and
/// `bpf_lookup_system_key(1)` released through `bpf_key_put` past the null
/// check, and without it; `bpf_key_put(0)`; and both lookups kept unreleased
/// at `exit`. `__success` (twice), `__failure __msg("Possibly NULL pointer
/// passed to trusted R1")` (three times) and `__failure __msg("Unreleased
/// reference")` (twice): the kernel loads the first two programs and ends
/// the other five.
const _: () = {
    #[inline(never)]
    fn acquire_release_user_key_reference(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Bpf,
        >,
    ) -> u64 {
        sleepable();
        let r1 = i64::from(-3_i32).cast_unsigned();
        let r2: u64 = 0;
        let r0 = bpf_lookup_user_key(
            i64::from(low32(r1).cast_signed()).cast_unsigned(),
            r2,
        );
        if let Some(r0) = r0 {
            let r1 = r0;
            bpf_key_put(r1);
        }
        0
    }

    #[inline(never)]
    fn acquire_release_system_key_reference(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Bpf,
        >,
    ) -> u64 {
        sleepable();
        let r1: u64 = 1;
        let r0 = bpf_lookup_system_key(r1);
        if let Some(r0) = r0 {
            let r1 = r0;
            bpf_key_put(r1);
        }
        0
    }

    #[inline(never)]
    fn user_key_reference_without_check(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Bpf,
        >,
    ) -> u64 {
        sleepable();
        let r1 = i64::from(-3_i32).cast_unsigned();
        let r2: u64 = 0;
        let r0 = bpf_lookup_user_key(
            i64::from(low32(r1).cast_signed()).cast_unsigned(),
            r2,
        )
        .map_or(ptr::null_mut(), Referenced::into_raw)
        .cast::<u8>();
        let r1 = r0;
        bpf_key_put(Referenced::from_raw(r1.cast()));
        0
    }

    #[inline(never)]
    fn system_key_reference_without_check(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Bpf,
        >,
    ) -> u64 {
        sleepable();
        let r1: u64 = 1;
        let r0 = bpf_lookup_system_key(r1)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        let r1 = r0;
        bpf_key_put(Referenced::from_raw(r1.cast()));
        0
    }

    #[inline(never)]
    fn release_with_null_key_pointer(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Bpf,
        >,
    ) -> u64 {
        sleepable();
        let r1 = ptr::null_mut::<u8>();
        bpf_key_put(Referenced::from_raw(r1.cast()));
        0
    }

    #[inline(never)]
    fn potential_reference_to_user_key(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Bpf,
        >,
    ) -> u64 {
        sleepable();
        let r1 = i64::from(-3_i32).cast_unsigned();
        let r2: u64 = 0;
        let r0 = bpf_lookup_user_key(
            i64::from(low32(r1).cast_signed()).cast_unsigned(),
            r2,
        );
        address(r0.as_ref().map_or(ptr::null(), Referenced::as_ptr))
    }

    #[inline(never)]
    fn potential_reference_to_system_key(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Bpf,
        >,
    ) -> u64 {
        sleepable();
        let r1: u64 = 1;
        let r0 = bpf_lookup_system_key(r1);
        address(r0.as_ref().map_or(ptr::null(), Referenced::as_ptr))
    }

    pending!(
        acquire_release_user_key_reference,
        acquire_release_system_key_reference,
        => [LinuxSafe, XDP]
    );
    breaks!(
        user_key_reference_without_check,
        system_key_reference_without_check,
        release_with_null_key_pointer,
        potential_reference_to_user_key,
        potential_reference_to_system_key,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ref_tracking.c:345` to `:478`, the releases of a lookup:
/// `bpf_sk_release` on the answer of `bpf_sk_lookup_tcp` (or
/// `bpf_skc_lookup_tcp`) with no null check; past `if r0 == 0` (or `if r0
/// != 0`); past the null check and again on the copy in `r6` after the
/// branch joins; and twice inside the branch. `SEC("tc")` with `__failure
/// __msg("type=sock_or_null expected=sock")`, `__failure
/// __msg("type=sock_common_or_null expected=sock")`, `__success __retval(0)`
/// (three times) and `__failure __msg("type=scalar expected=sock")` (twice):
/// the kernel loads the third to fifth programs and ends the other four.
const _: () = {
    #[inline(never)]
    fn tracking_release_reference_without_check(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let r1 = r0;
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn to_sock_common_without_check(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, true);
        let r1 = r0;
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn reference_tracking_release_reference(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let r1 = r0;
        if r0.is_null() {
            return 0;
        }
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn release_reference_to_sock_common(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, true);
        let r1 = r0;
        if r0.is_null() {
            return 0;
        }
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn reference_tracking_release_reference_2(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let r1 = r0;
        if r0.is_null() {
            return 0;
        }
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn reference_tracking_release_reference_twice(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let r1 = r0;
        let r6 = r0;
        if !r0.is_null() {
            bpf_sk_release(r1.cast());
        }
        let r1 = r6;
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn release_reference_twice_inside_branch(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let r1 = r0;
        let r6 = r0;
        if r0.is_null() {
            return 0;
        }
        bpf_sk_release(r1.cast());
        let r1 = r6;
        bpf_sk_release(r1.cast())
    }

    pending!(
        reference_tracking_release_reference,
        release_reference_to_sock_common,
        reference_tracking_release_reference_2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        tracking_release_reference_without_check,
        to_sock_common_without_check,
        reference_tracking_release_reference_twice,
        release_reference_twice_inside_branch,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ref_tracking.c:480` to `:545`, "reference tracking:
/// alloc, check, free in one subbranch" and "... in both subbranches": past
/// the check `data + 16 <= data_end`, `r6` loads the 4 bytes at offset 8
/// (`offsetof(struct __sk_buff, mark)`) of the packet, and the answer of
/// `bpf_sk_lookup_tcp` returns unreleased where `r6` stands non-zero, or is
/// released past its null check on both sides. `__failure
/// __msg("Unreleased reference") __flag(BPF_F_ANY_ALIGNMENT)` and
/// `__success __retval(0) __flag(BPF_F_ANY_ALIGNMENT)`: the kernel ends the
/// first load and loads the second.
const _: () = {
    #[inline(never)]
    fn check_free_in_one_subbranch(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let range = packet.as_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(16);
        if r0 > r3 {
            return address(r0);
        }
        let r6 = load32(r2, 8);
        let r0 = sk_lookup(context.cast(), r10, false);
        if r6 != 0 {
            return address(r0);
        }
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn check_free_in_both_subbranches(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let range = packet.as_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(16);
        if r0 > r3 {
            return address(r0);
        }
        let _r6 = load32(r2, 8);
        let r0 = sk_lookup(context.cast(), r10, false);
        if r0.is_null() {
            return 0;
        }
        let r1 = r0;
        bpf_sk_release(r1.cast())
    }

    breaks!(check_free_in_one_subbranch => [LinuxSafe, XDP]);
    pending!(check_free_in_both_subbranches => [LinuxSafe, XDP]);
};

/// `progs/verifier_ref_tracking.c:547` to `:768`, the references across
/// local calls: the unchecked answer of `bpf_sk_lookup_tcp` handed to a
/// local function that releases it past its null check, and released again
/// by the caller through its copy in `r6`; a local function that looks a
/// socket up, spills it at `r10 - 8` of the caller and returns it, the
/// caller dropping it; a local function that looks a socket up and returns
/// it, the caller releasing it past its null check; and a local function
/// that spills `r10 - 8` of the caller at its own `r10 - 8`, calls one that
/// looks a socket up and stores the answer through the spilled pointer, the
/// caller dropping it, or releasing it past its null check through the
/// slot. `SEC("tc")` with `__success __retval(0)`, `__failure
/// __msg("type=scalar expected=sock")`, `__failure __msg("Unreleased
/// reference")`, `__success __retval(POINTER_VALUE)`, `__failure
/// __msg("Unreleased reference")` and `__success __retval(0)`: the kernel
/// loads the first, the fourth and the sixth program and ends the other
/// three.
const _: () = {
    #[inline(never)]
    #[allow(non_snake_case)]
    fn call_free_reference_in_subprog__1(r1: *const u8) -> u64 {
        let r2 = r1;
        if r2.is_null() {
            return 0;
        }
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn call_free_reference_in_subprog(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let r1 = r0;
        call_free_reference_in_subprog__1(r1);
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn reference_in_subprog_and_outside__1(r1: *const u8) -> u64 {
        let r2 = r1;
        if r2.is_null() {
            return 0;
        }
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn reference_in_subprog_and_outside(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let r1 = r0;
        let r6 = r0;
        reference_in_subprog_and_outside__1(r1);
        let r1 = r6;
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn alloc_leak_reference_in_subprog__1(
        context: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        r4: *mut u8,
    ) -> u64 {
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r6 = r4;
        let r0 = sk_lookup(context.cast(), r10, false);
        store64(r6, 0, address(r0));
        address(r0)
    }

    #[inline(never)]
    fn alloc_leak_reference_in_subprog(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        let r0 = alloc_leak_reference_in_subprog__1(context.cast(), r4);
        let _r1 = r0;
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn alloc_in_subprog_release_outside__1(
        context: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> *const u8 {
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        sk_lookup(context.cast(), r10, false)
    }

    #[inline(never)]
    fn alloc_in_subprog_release_outside(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r0 = alloc_in_subprog_release_outside__1(context.cast());
        let r1 = r0;
        if r0.is_null() {
            return 0;
        }
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn ptr_leak_into_caller_stack__2(
        context: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> *const u8 {
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        sk_lookup(context.cast(), r10, false)
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn ptr_leak_into_caller_stack__1(
        context: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        r4: *mut u8,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r5 = r10;
        r5 = r5.wrapping_offset(-8);
        store64(r5, 0, address(r4));
        let r0 = ptr_leak_into_caller_stack__2(context.cast());
        let mut r5 = r10;
        r5 = r5.wrapping_offset(-8);
        let r4: *mut u8 =
            ptr::with_exposed_provenance_mut(offset(load64(r5, 0)));
        store64(r4, 0, address(r0));
        address(r0)
    }

    #[inline(never)]
    fn ptr_leak_into_caller_stack(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        ptr_leak_into_caller_stack__1(context.cast(), r4);
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn ptr_spill_into_caller_stack__2(
        context: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> *const u8 {
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        sk_lookup(context.cast(), r10, false)
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn ptr_spill_into_caller_stack__1(
        context: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        r4: *mut u8,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r5 = r10;
        r5 = r5.wrapping_offset(-8);
        store64(r5, 0, address(r4));
        let r0 = ptr_spill_into_caller_stack__2(context.cast());
        let mut r5 = r10;
        r5 = r5.wrapping_offset(-8);
        let r4: *mut u8 =
            ptr::with_exposed_provenance_mut(offset(load64(r5, 0)));
        store64(r4, 0, address(r0));
        if r0.is_null() {
            return 0;
        }
        let r1: *const u8 = ptr::with_exposed_provenance(offset(load64(r4, 0)));
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn ptr_spill_into_caller_stack(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let mut r4 = r10;
        r4 = r4.wrapping_offset(-8);
        ptr_spill_into_caller_stack__1(context.cast(), r4);
        0
    }

    pending!(
        call_free_reference_in_subprog,
        alloc_in_subprog_release_outside,
        ptr_spill_into_caller_stack,
        => [LinuxSafe, XDP]
    );
    breaks!(
        reference_in_subprog_and_outside,
        alloc_leak_reference_in_subprog,
        ptr_leak_into_caller_stack,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ref_tracking.c:770` to `:859`, "reference tracking:
/// allow LD_ABS", "... forbid LD_ABS while holding reference", "... allow
/// LD_IND" and "... forbid LD_IND while holding reference": the legacy loads
/// of 1, 2 and 4 bytes at `skb[0]` after the release of the answer of
/// `bpf_sk_lookup_tcp`, or before it, and the legacy load of 4 bytes at
/// `skb[r7 - 0x200000]` on `r7 = 1` after the release, or before it, the
/// program returning `r7`. `SEC("tc")` with `__success __retval(0)`,
/// `__failure __msg("BPF_LD_[ABS|IND] would lead to reference leak")`,
/// `__success __retval(1)` and the same failure: the kernel loads the first
/// and the third program and ends the other two.
const _: () = {
    #[inline(never)]
    fn reference_tracking_allow_ld_abs(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r6 = context;
        let r0 = sk_lookup(r6.cast(), r10, false);
        let r1 = r0;
        if !r0.is_null() {
            bpf_sk_release(r1.cast());
        }
        let Some(_r0) = legacy_load::<1>(packet, 0) else {
            return 0;
        };
        let Some(_r0) = legacy_load::<2>(packet, 0) else {
            return 0;
        };
        let Some(r0) = legacy_load::<4>(packet, 0) else {
            return 0;
        };
        r0
    }

    #[inline(never)]
    fn ld_abs_while_holding_reference(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r6 = context;
        let sk = sk_lookup(r6.cast(), r10, false);
        let Some(_r0) = legacy_load::<1>(packet, 0) else {
            return 0;
        };
        let Some(_r0) = legacy_load::<2>(packet, 0) else {
            return 0;
        };
        let Some(r0) = legacy_load::<4>(packet, 0) else {
            return 0;
        };
        let _ = sk;
        let r1: *const u8 = ptr::with_exposed_provenance(offset(r0));
        if r0 == 0 {
            return r0;
        }
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn reference_tracking_allow_ld_ind(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r6 = context;
        let r0 = sk_lookup(r6.cast(), r10, false);
        let r1 = r0;
        if !r0.is_null() {
            bpf_sk_release(r1.cast());
        }
        let r7: u64 = 1;
        let off = low32(r7).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        r7
    }

    #[inline(never)]
    fn ld_ind_while_holding_reference(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r6 = context;
        let r0 = sk_lookup(r6.cast(), r10, false);
        let r4 = r0;
        let r7: u64 = 1;
        let off = low32(r7).cast_signed().wrapping_add(-0x200000);
        let Some(_r0) = legacy_load::<4>(packet, off) else {
            return 0;
        };
        let r0 = r7;
        let r1 = r4;
        if r1.is_null() {
            return r0;
        }
        bpf_sk_release(r1.cast())
    }

    pending!(
        reference_tracking_allow_ld_abs,
        reference_tracking_allow_ld_ind,
        => [LinuxSafe, XDP]
    );
    breaks!(
        ld_abs_while_holding_reference,
        ld_ind_while_holding_reference,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ref_tracking.c:861` to `:976`, the tail calls: the answer
/// of `bpf_sk_lookup_tcp` released where non-null and a tail call of slot 3
/// of `map_prog1_tc` where null; released before the tail call; kept in `r6`
/// across the tail call and released after it; and checked non-null, kept
/// across a tail call of slot 0 and released after it. `SEC("tc")` with
/// `__success __retval(0)` (twice) and `__failure __msg("tail_call would
/// lead to reference leak")` (twice): the kernel loads the first two
/// programs and ends the other two.
const _: () = {
    static MAP_PROG1_TC: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PROG_ARRAY, 4, 4, 4, 0);

    #[inline(never)]
    fn check_reference_or_tail_call(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let map_prog1_tc = &raw const MAP_PROG1_TC;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r7 = context;
        let r0 = sk_lookup(r7.cast(), r10, false);
        let r1 = r0;
        if !r1.is_null() {
            return bpf_sk_release(r1.cast());
        }
        let r3: u64 = 3;
        let r1 = r7;
        bpf_tail_call(r1, map_prog1_tc, u64::from(low32(r3)));
        0
    }

    #[inline(never)]
    fn release_reference_then_tail_call(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let map_prog1_tc = &raw const MAP_PROG1_TC;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r7 = context;
        let r0 = sk_lookup(r7.cast(), r10, false);
        let r1 = r0;
        if !r1.is_null() {
            bpf_sk_release(r1.cast());
        }
        let r3: u64 = 3;
        let r1 = r7;
        bpf_tail_call(r1, map_prog1_tc, u64::from(low32(r3)));
        0
    }

    #[inline(never)]
    fn possible_reference_over_tail_call(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let map_prog1_tc = &raw const MAP_PROG1_TC;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r7 = context;
        let r0 = sk_lookup(r7.cast(), r10, false);
        let r6 = r0;
        let r3: u64 = 3;
        let r1 = r7;
        bpf_tail_call(r1, map_prog1_tc, u64::from(low32(r3)));
        let r0: u64 = 0;
        let r1 = r6;
        if r1.is_null() {
            return r0;
        }
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn checked_reference_over_tail_call(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let map_prog1_tc = &raw const MAP_PROG1_TC;
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r7 = context;
        let r0 = sk_lookup(r7.cast(), r10, false);
        let r6 = r0;
        if r0.is_null() {
            return ended();
        }
        let r3: u64 = 0;
        let r1 = r7;
        bpf_tail_call(r1, map_prog1_tc, u64::from(low32(r3)));
        let r1 = r6;
        bpf_sk_release(r1.cast())
    }

    pending!(
        check_reference_or_tail_call,
        release_reference_then_tail_call,
        => [LinuxSafe, XDP]
    );
    breaks!(
        possible_reference_over_tail_call,
        checked_reference_over_tail_call,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ref_tracking.c:978` to `:1097`, the uses of the socket a
/// lookup answers: `r1 = r0; r1 += 5` before the null check, or after it,
/// handed to `bpf_sk_release`; a 4-byte load at offset 4 (`family`) past the
/// null check, then the release; a 4-byte store of `r2 = 42 ll` at
/// `offsetof(struct bpf_sock, mark)` (16); an 8-byte load at offset 0; and a
/// 4-byte load through `r1` after the release, a register the call leaves
/// unwritten. `SEC("tc")` with `__failure __msg("R1 pointer arithmetic on
/// sock_or_null prohibited")`, `__failure __msg("R1 pointer arithmetic on
/// sock prohibited")`, `__success __retval(0)`, `__failure __msg("cannot
/// write into sock")`, `__failure __msg("invalid sock access off=0
/// size=8")` and `__failure __msg("!read_ok")`: the kernel loads the third
/// program and ends the other five.
const _: () = {
    #[inline(never)]
    fn and_release_sock_or_null(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let mut r1 = r0;
        r1 = r1.wrapping_add(5);
        if r0.is_null() {
            return 0;
        }
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn tracking_mangle_and_release_sock(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let mut r1 = r0;
        if r0.is_null() {
            return 0;
        }
        r1 = r1.wrapping_add(5);
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn reference_tracking_access_member(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let r6 = r0;
        if r0.is_null() {
            return 0;
        }
        let _r2 = load32(r0, 4);
        let r1 = r6;
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn reference_tracking_write_to_member(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let r6 = r0;
        if r0.is_null() {
            return ended();
        }
        let r1 = r6;
        let r2: u64 = 42;
        store32(r1.cast_mut(), 16, r2);
        let r1 = r6;
        bpf_sk_release(r1.cast());
        0
    }

    #[inline(never)]
    fn _64_bit_access_of_member(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let r6 = r0;
        if r0.is_null() {
            return 0;
        }
        let _r2 = ended();
        let r1 = r6;
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn reference_tracking_access_after_release(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let r1 = r0;
        if r0.is_null() {
            return 0;
        }
        let r0 = bpf_sk_release(r1.cast());
        let _r2 = ended();
        r0
    }

    pending!(reference_tracking_access_member => [LinuxSafe, XDP]);
    breaks!(
        and_release_sock_or_null,
        tracking_mangle_and_release_sock,
        reference_tracking_write_to_member,
        _64_bit_access_of_member,
        reference_tracking_access_after_release,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ref_tracking.c:1099`, "reference tracking: direct access
/// for lookup": past the check `data + 64 <= data_end`, the program hands
/// the packet itself as the 36-byte tuple of `bpf_sk_lookup_tcp`, loads 4
/// bytes at offset 4 of the answer past its null check and releases it.
/// `__success __retval(0)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn tracking_direct_access_for_lookup(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let r2 = range.start;
        let r3 = range.end;
        let mut r0 = r2;
        r0 = r0.wrapping_add(64);
        if r0 > r3 {
            return address(r0);
        }
        let r3: u32 = 36;
        let r4: u64 = 0;
        let r5: u64 = 0;
        let r0 = bpf_sk_lookup_tcp(context, r2, u64::from(r3), r4, r5);
        let r6 = r0;
        if r0.is_null() {
            return 0;
        }
        let _r2 = load32(r0.cast(), 4);
        let r1 = r6;
        bpf_sk_release(r1.cast())
    }

    pending!(tracking_direct_access_for_lookup => [LinuxSafe, XDP]);
};

/// `progs/verifier_ref_tracking.c:1131` to `:1287`, the pointers derived
/// from the socket of `bpf_sk_lookup_tcp`, used after its release: 4 bytes
/// at `offsetof(struct bpf_tcp_sock, snd_cwnd)` (0) of `bpf_tcp_sock(sk)`;
/// 4 bytes at `offsetof(struct bpf_sock, type)` (8) of `bpf_sk_fullsock(sk)`
/// and of `bpf_sk_fullsock(bpf_tcp_sock(sk))`; 4 bytes at `type` of `sk`
/// after `bpf_sk_release(bpf_tcp_sock(sk))`; and 4 bytes at
/// `offsetof(struct bpf_sock, src_port)` (44) of `bpf_get_listener_sock(sk)`,
/// which the kernel holds apart from the reference of `sk`, each derived
/// pointer checked non-null and `sk` released where it answers null.
/// `SEC("tc")` with `__failure __msg("invalid mem access")` (four times,
/// three under `BPF_F_ANY_ALIGNMENT`) and `__success __retval(0)`: the
/// kernel loads the fifth program and ends the other four.
const _: () = {
    #[inline(never)]
    fn bpf_tcp_sock_after_release(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        if r0.is_null() {
            return 0;
        }
        let r6 = r0;
        let r1 = r0;
        let r0 = bpf_tcp_sock(r1.cast());
        if r0.is_null() {
            let r1 = r6;
            return bpf_sk_release(r1.cast());
        }
        let r7 = r0;
        let r1 = r6;
        bpf_sk_release(r1.cast());
        load32(r7.cast(), 0)
    }

    #[inline(never)]
    fn bpf_sk_fullsock_after_release(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        if r0.is_null() {
            return 0;
        }
        let r6 = r0;
        let r1 = r0;
        let r0 = bpf_sk_fullsock(r1.cast());
        if r0.is_null() {
            let r1 = r6;
            return bpf_sk_release(r1.cast());
        }
        let r7 = r0;
        let r1 = r6;
        bpf_sk_release(r1.cast());
        load32(r7.cast(), 8)
    }

    #[inline(never)]
    fn sk_fullsock_tp_after_release(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        if r0.is_null() {
            return 0;
        }
        let r6 = r0;
        let r1 = r0;
        let r0 = bpf_tcp_sock(r1.cast());
        if r0.is_null() {
            let r1 = r6;
            return bpf_sk_release(r1.cast());
        }
        let r1 = r0;
        let r0 = bpf_sk_fullsock(r1.cast());
        let r1 = r6;
        let r6 = r0;
        let r0 = bpf_sk_release(r1.cast());
        if r6.is_null() {
            return r0;
        }
        load32(r6.cast(), 8)
    }

    #[inline(never)]
    fn after_bpf_sk_release_tp(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        if r0.is_null() {
            return 0;
        }
        let r6 = r0;
        let r1 = r0;
        let r0 = bpf_tcp_sock(r1.cast());
        if r0.is_null() {
            let r1 = r6;
            return bpf_sk_release(r1.cast());
        }
        let r1 = r0;
        bpf_sk_release(r1.cast());
        load32(r6, 8)
    }

    #[inline(never)]
    fn after_bpf_sk_release_sk(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        if r0.is_null() {
            return 0;
        }
        let r6 = r0;
        let r1 = r0;
        let r0 = bpf_get_listener_sock(r1.cast());
        if r0.is_null() {
            let r1 = r6;
            return bpf_sk_release(r1.cast());
        }
        let r1 = r6;
        let r6 = r0;
        bpf_sk_release(r1.cast());
        load32(r6.cast(), 44)
    }

    pending!(after_bpf_sk_release_sk => [LinuxSafe, XDP]);
    breaks!(
        bpf_tcp_sock_after_release,
        bpf_sk_fullsock_after_release,
        sk_fullsock_tp_after_release,
        after_bpf_sk_release_tp,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ref_tracking.c:1289` to `:1353`, "reference tracking:
/// bpf_sk_release(listen_sk)" and "... tp->snd_cwnd after
/// bpf_sk_fullsock(sk) and bpf_tcp_sock(sk)": the answer of
/// `bpf_get_listener_sock(sk)` handed to `bpf_sk_release`, then `type` of
/// `sk` loaded and `sk` released; and `r7 = bpf_sk_fullsock(sk)` and `r8 =
/// bpf_tcp_sock(sk)`, `snd_cwnd` loaded through `r8` where `r7` alone stands
/// checked non-null. `SEC("tc") __failure __msg("release helper
/// bpf_sk_release expects referenced PTR_TO_BTF_ID passed to R1")` and
/// `__failure __msg("invalid mem access")`: the kernel ends both loads.
const _: () = {
    #[inline(never)]
    fn bpf_sk_release_listen_sk(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        if r0.is_null() {
            return 0;
        }
        let r6 = r0;
        let r1 = r0;
        let r0 = bpf_get_listener_sock(r1.cast());
        if r0.is_null() {
            let r1 = r6;
            return bpf_sk_release(r1.cast());
        }
        let r1 = r0;
        bpf_sk_release(r1.cast());
        let _r0 = load32(r6, 8);
        let r1 = r6;
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn and_bpf_tcp_sock_sk(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        if r0.is_null() {
            return 0;
        }
        let r6 = r0;
        let r1 = r0;
        let r7 = bpf_sk_fullsock(r1.cast());
        let r1 = r6;
        let r8 = bpf_tcp_sock(r1.cast());
        if r7.is_null() {
            let r1 = r6;
            return bpf_sk_release(r1.cast());
        }
        let _r0 = load32(r8.cast(), 0);
        let r1 = r6;
        bpf_sk_release(r1.cast())
    }

    breaks!(bpf_sk_release_listen_sk, and_bpf_tcp_sock_sk => [LinuxSafe, XDP]);
};

/// `progs/verifier_ref_tracking.c:1355` to `:1454`, "reference tracking:
/// branch tracking valid pointer null comparison", "... branch tracking valid
/// pointer value comparison", "... bpf_sk_release(btf_tcp_sock)" and "... use
/// ptr from bpf_skc_to_tcp_sock() after release": the answer of
/// `bpf_sk_lookup_tcp` in `r6`, `r3` set apart on `if r6 != 0`, then
/// released past `if r6 == 0`; released past `if r6 == 0` and `if r6 ==
/// 1234`, which keeps it at `exit`; `bpf_skc_to_tcp_sock(sk)` released in
/// place of `sk` where non-null; and its first byte loaded after the release
/// of `sk`. `SEC("tc")` with `__success __retval(0)`, `__failure
/// __msg("Unreleased reference")`, `__success __retval(0)` and `__failure
/// __msg("invalid mem access")`: the kernel loads the first and the third
/// program and ends the other two.
const _: () = {
    #[inline(never)]
    fn tracking_valid_pointer_null_comparison(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let r6 = r0;
        let mut _r3: u64 = 1;
        if r6.is_null() {
            _r3 = 0;
        }
        if r6.is_null() {
            return 0;
        }
        let r1 = r6;
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn tracking_valid_pointer_value_comparison(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        let r6 = r0;
        let _r3: u64 = 1;
        if r6.is_null() {
            return 0;
        }
        let _r3: u64 = 0;
        if address(r6) == 1234 {
            return address(r0);
        }
        let r1 = r6;
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn sk_release_btf_tcp_sock(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        if r0.is_null() {
            return 0;
        }
        let r6 = r0;
        let r1 = r0;
        let r0 = bpf_skc_to_tcp_sock(r1.cast());
        if r0.is_null() {
            let r1 = r6;
            return bpf_sk_release(r1.cast());
        }
        let r1 = r0;
        bpf_sk_release(r1.cast())
    }

    #[inline(never)]
    fn to_tcp_sock_after_release(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 48];
        let r10 = frame.as_mut_ptr().wrapping_add(48);
        let r0 = sk_lookup(context.cast(), r10, false);
        if r0.is_null() {
            return 0;
        }
        let r6 = r0;
        let r1 = r0;
        let r0 = bpf_skc_to_tcp_sock(r1.cast());
        if r0.is_null() {
            let r1 = r6;
            return bpf_sk_release(r1.cast());
        }
        let r7 = r0;
        let r1 = r6;
        bpf_sk_release(r1.cast());
        load8(r7, 0)
    }

    pending!(
        tracking_valid_pointer_null_comparison,
        sk_release_btf_tcp_sock,
        => [LinuxSafe, XDP]
    );
    breaks!(
        tracking_valid_pointer_value_comparison,
        to_tcp_sock_after_release,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_ref_tracking.c:1456`, "reference tracking: try to leak
/// released ptr reg": past a lookup of the key 0 of `r10 - 4` in
/// `map_array_48b` (48-byte `struct test_val`), the program reserves 8
/// bytes of `map_ringbuf`, discards the record past its null check and
/// stores the discarded pointer `r8` into the map value. `SEC("socket")
/// __success __failure_unpriv __msg_unpriv("R8 !read_ok") __retval(0)`: the
/// kernel loads the program for the privileged loader, which holds the
/// discarded pointer as a scalar, and ends it for the unprivileged loader,
/// which holds it unwritten.
///
/// The unprivileged loader reads as `to_leak_released_ptr_reg_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    static MAP_RINGBUF: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_RINGBUF, 0, 0, 4096, 0);

    #[inline(never)]
    fn to_leak_released_ptr_reg(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let map_ringbuf = &raw const MAP_RINGBUF;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r0: u64 = 0;
        store32(r10, -4, r0);
        let Some(r0) = value else {
            return 0;
        };
        let r9 = r0.as_mut_ptr();
        let r2: u64 = 8;
        let r3: u64 = 0;
        let r0 = bpf_ringbuf_reserve(map_ringbuf, r2, r3);
        if r0.is_null() {
            return 0;
        }
        let r8 = r0;
        let r1 = r8;
        bpf_ringbuf_discard(r1, 0);
        store64(r9, 0, address(r8));
        0
    }

    #[inline(never)]
    fn to_leak_released_ptr_reg_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let map_ringbuf = &raw const MAP_RINGBUF;
        let mut frame = [0_u8; 4];
        let r10 = frame.as_mut_ptr().wrapping_add(4);
        let r0: u64 = 0;
        store32(r10, -4, r0);
        let Some(r0) = value else {
            return 0;
        };
        let r9 = r0.as_mut_ptr();
        let r2: u64 = 8;
        let r3: u64 = 0;
        let r0 = bpf_ringbuf_reserve(map_ringbuf, r2, r3);
        if r0.is_null() {
            return 0;
        }
        let r8 = r0;
        let r1 = r8;
        bpf_ringbuf_discard(r1, 0);
        store64(r9, 0, address(r8));
        0
    }

    pending!(to_leak_released_ptr_reg => [LinuxSafe, XDP]);
    breaks!(to_leak_released_ptr_reg_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/nested_acquire.c:11` and `:22`, `test_nested_acquire_nonzero` and
/// `test_nested_acquire_zero`: a `tp_btf/tcp_probe` program hands
/// `&sk->sk_write_queue`, a field of the trusted socket the tracepoint
/// passes, to `bpf_kfunc_nested_acquire_nonzero_offset_test`, or
/// `&sk->__sk_common`, the field at offset 0, to
/// `bpf_kfunc_nested_acquire_zero_offset_test`, and releases the answer
/// through `bpf_kfunc_nested_release_test`, returning 0. `__success`
/// (both): the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn test_nested_acquire_nonzero(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let sk = trusted_argument::<kernel::Sock>(
            core::ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let sk_write_queue = core::ptr::from_ref(&sk.get().sk_write_queue);
        let ptr = bpf_kfunc_nested_acquire_nonzero_offset_test(
            sk_write_queue.cast_mut().cast(),
        );
        bpf_kfunc_nested_release_test(ptr);
        0
    }

    #[inline(never)]
    fn test_nested_acquire_zero(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let sk = trusted_argument::<kernel::Sock>(
            core::ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let sk_common = core::ptr::from_ref(&sk.get().__sk_common);
        let ptr = bpf_kfunc_nested_acquire_zero_offset_test(
            sk_common.cast_mut().cast(),
        );
        bpf_kfunc_nested_release_test(ptr);
        0
    }

    pending!(
        test_nested_acquire_nonzero,
        test_nested_acquire_zero,
        => [LinuxSafe, XDP]
    );
};

/// `progs/cb_refs.c:18` to `:112`, the references a callback of
/// `bpf_for_each_map_elem` reaches through `callback_ctx`, the frame slot of
/// the caller that holds `p`, on the 16-entry array `array_map` of `struct
/// map_value` (`ptr` 0, a `__kptr` to `struct prog_test_ref_kfunc`):
/// `underflow_prog` acquires `p` and hands its slot to `cb1`, which releases
/// the pointer it loads from the slot, then releases `p` itself; `leak_prog`
/// hands the slot of a null `p` to `cb2`, which stores a new acquisition into
/// it, then moves `p` into the `ptr` field of the value and releases the
/// pointer the exchange answers; `nested_cb` acquires `p` and hands a zeroed
/// `int` slot to `cb3`, which acquires a reference it keeps and walks the map
/// once more with `cb`, then releases `p`; `non_cb_transfer_ref` acquires
/// `p`, calls `cb1` directly on its slot and acquires once more. `SEC("?tc")`
/// with the table `cb_refs_tests` of `prog_tests/cb_refs.c`, which loads each
/// program alone and states `ASSERT_ERR(cb_refs__load(skel))` with the log
/// lines "release kfunc bpf_kfunc_call_test_release expects referenced
/// PTR_TO_BTF_ID passed to R1", "Possibly NULL pointer passed to helper R2",
/// "Unreleased reference id=5 alloc_insn=2" and "Unreleased reference id=4
/// alloc_insn=1": the kernel ends the four loads.
const _: () = {
    /// `struct map_value` (`progs/cb_refs.c`, 8 bytes): `ptr` 0.
    #[repr(C)]
    struct MapValue {
        ptr: Kptr<kernel::ProgTestRefKfunc>,
    }

    static ARRAY_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 16, 0).value::<MapValue>();

    #[inline(never)]
    extern "C" fn cb1(
        _map: *const BpfMap,
        _key: *const u8,
        _value: *mut u8,
        ctx: *mut u8,
    ) -> i64 {
        let p = ptr::with_exposed_provenance_mut::<u8>(offset(load64(ctx, 0)));
        bpf_kfunc_call_test_release(Referenced::from_raw(p.cast()));
        0
    }

    #[inline(never)]
    fn underflow_prog(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let array_map = &raw const ARRAY_MAP;
        let mut sl: u64 = 0;
        let mut p = bpf_kfunc_call_test_acquire(&raw mut sl)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if p.is_null() {
            return 0;
        }
        bpf_for_each_map_elem(array_map, cb1, (&raw mut p).cast(), 0);
        bpf_kfunc_call_test_release(Referenced::from_raw(p.cast()));
        0
    }

    #[inline(never)]
    extern "C" fn cb2(
        _map: *const BpfMap,
        _key: *const u8,
        _value: *mut u8,
        ctx: *mut u8,
    ) -> i64 {
        let mut sl: u64 = 0;
        store64(
            ctx,
            0,
            address(
                bpf_kfunc_call_test_acquire(&raw mut sl)
                    .map_or(ptr::null_mut(), Referenced::into_raw)
                    .cast::<u8>(),
            ),
        );
        0
    }

    #[inline(never)]
    fn leak_prog(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let array_map = &raw const ARRAY_MAP;
        let Some(v) = value else {
            return 0;
        };
        let mut p: *mut u8 = ptr::null_mut();
        bpf_for_each_map_elem(array_map, cb2, (&raw mut p).cast(), 0);
        let p = raw::bpf_kptr_xchg(v.as_mut_ptr(), p);
        if !p.is_null() {
            bpf_kfunc_call_test_release(Referenced::from_raw(p.cast()));
        }
        0
    }

    #[inline(never)]
    extern "C" fn cb(
        _map: *const BpfMap,
        _key: *const u8,
        _value: *mut u8,
        _ctx: *mut u8,
    ) -> i64 {
        0
    }

    #[inline(never)]
    extern "C" fn cb3(
        array_map: *const BpfMap,
        _key: *const u8,
        _value: *mut u8,
        _ctx: *mut u8,
    ) -> i64 {
        let mut sl: u64 = 0;
        let mut p: *mut u8 = ptr::null_mut();
        let _acquired = bpf_kfunc_call_test_acquire(&raw mut sl);
        bpf_for_each_map_elem(array_map, cb, (&raw mut p).cast(), 0);
        0
    }

    #[inline(never)]
    fn nested_cb(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let array_map = &raw const ARRAY_MAP;
        let mut sl: u64 = 0;
        let Some(p) = bpf_kfunc_call_test_acquire(&raw mut sl) else {
            return 0;
        };
        let mut sp: i32 = 0;
        bpf_for_each_map_elem(array_map, cb3, (&raw mut sp).cast(), 0);
        bpf_kfunc_call_test_release(p);
        0
    }

    #[inline(never)]
    fn non_cb_transfer_ref(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut sl: u64 = 0;
        let mut p = bpf_kfunc_call_test_acquire(&raw mut sl)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if p.is_null() {
            return 0;
        }
        cb1(
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            (&raw mut p).cast(),
        );
        bpf_kfunc_call_test_acquire(&raw mut sl)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        0
    }

    breaks!(
        underflow_prog,
        leak_prog,
        nested_cb,
        non_cb_transfer_ref,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_sk_lookup_kern.c:22` to `:180`, the nine `?tc` programs of
/// the object `ref_track`: `get_tuple` (static) reads the IPv4 header at
/// `data + nh_off` (20 bytes, `ihl * 4`, `protocol` 9, the tuple at `saddr`
/// 12) or the IPv6 header (40 bytes, `nexthdr` 6, the tuple at `saddr` 8),
/// setting `*ipv4` to true in both branches as the source does, and answers
/// null where the header passes `data_end`, where `data + nh_off + ihl_len`
/// passes it or where the protocol differs from `IPPROTO_TCP`;
/// `sk_lookup_success` returns `TC_ACT_SHOT` (2) where the 14-byte Ethernet
/// header passes `data_end`, where `get_tuple` answers null or where `tuple +
/// sizeof *tuple` (36 tuples of 36 bytes past it) passes `data_end`, looks up
/// `tuple_len` bytes (12 for IPv4, 36 otherwise), prints `"sk=%d\n"`,
/// releases a non-null socket and returns `TC_ACT_OK` (0) or
/// `TC_ACT_UNSPEC` (-1); `sk_lookup_success_simple` looks up the zeroed
/// 36-byte tuple and releases a non-null socket; `err_use_after_free` loads
/// `sk->family` past the release, `err_modify_sk_pointer` and
/// `err_modify_sk_or_null_pointer` add `sizeof(struct bpf_sock)` (80) to the
/// socket before and after its null check, `err_no_release` drops the
/// socket, `err_release_twice` and `err_release_unchecked` release the
/// unchecked socket, and `err_no_release_subcall` calls the global
/// `lookup_no_release`, which drops it. `prog_tests/reference_tracking.c`
/// loads each program alone through `bpf_program__set_autoload` and states
/// `ASSERT_OK(err, name)` on `bpf_object__load` for a name without `err_`
/// and on its failure for a name with `err_`: the kernel loads
/// `sk_lookup_success` and `sk_lookup_success_simple` and ends the load of
/// the seven `err_` programs (`R1 invalid mem access 'scalar'`, `R1
/// pointer arithmetic on sock prohibited`, `R1 pointer arithmetic on
/// sock_or_null prohibited, null-check it first`, `Unreleased reference`,
/// `R1 type=sock_or_null expected=sock`).
const _: () = {
    #[inline(always)]
    fn get_tuple(
        data: *const u8,
        nh_off: usize,
        data_end: *const u8,
        eth_proto: u64,
        ipv4: &mut bool,
    ) -> *const u8 {
        let mut result: *const u8 = ptr::null();
        let mut ihl_len: usize = 0;
        let mut proto: u64 = 0;
        if eth_proto == u64::from(0x0800_u16.to_be()) {
            let iph = data.wrapping_add(nh_off);
            if iph.wrapping_add(20) > data_end {
                return ptr::null();
            }
            ihl_len = offset((load8(iph, 0) & 0xf) * 4);
            proto = load8(iph, 9);
            *ipv4 = true;
            result = iph.wrapping_add(12);
        } else if eth_proto == u64::from(0x86DD_u16.to_be()) {
            let ip6h = data.wrapping_add(nh_off);
            if ip6h.wrapping_add(40) > data_end {
                return ptr::null();
            }
            ihl_len = 40;
            proto = load8(ip6h, 6);
            *ipv4 = true;
            result = ip6h.wrapping_add(8);
        }
        if data.wrapping_add(nh_off).wrapping_add(ihl_len) > data_end
            || proto != 6
        {
            return ptr::null();
        }
        result
    }

    #[inline(always)]
    fn lookup(
        skb: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        tuple: &[u8; 36],
    ) -> *const u8 {
        bpf_sk_lookup_tcp(
            skb.cast(),
            tuple.as_ptr(),
            36,
            (-1_i64).cast_unsigned(),
            0,
        )
        .cast()
    }

    #[inline(never)]
    fn sk_lookup_success(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let range = packet.as_ptr_range();
        let data_end = range.end;
        let data = range.start;
        let eth = data;
        if eth.wrapping_add(14) > data_end {
            return 2;
        }
        let mut ipv4 = false;
        let tuple = get_tuple(data, 14, data_end, load16(eth, 12), &mut ipv4);
        if tuple.is_null() || tuple.wrapping_add(36 * 36) > data_end {
            return 2;
        }
        let tuple_len: u32 = if ipv4 { 12 } else { 36 };
        let sk = bpf_sk_lookup_tcp(
            context,
            tuple,
            u64::from(tuple_len),
            (-1_i64).cast_unsigned(),
            0,
        );
        let fmt = b"sk=%d\n\0";
        bpf_trace_printk(fmt.as_ptr(), 7);
        if !sk.is_null() {
            bpf_sk_release(sk.cast());
        }
        if sk.is_null() {
            i64::from(-1_i32).cast_unsigned()
        } else {
            0
        }
    }

    #[inline(never)]
    fn sk_lookup_success_simple(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let tuple = [0_u8; 36];
        let sk = lookup(context.cast(), &tuple);
        if !sk.is_null() {
            bpf_sk_release(sk.cast());
        }
        0
    }

    #[inline(never)]
    fn err_use_after_free(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let tuple = [0_u8; 36];
        let mut family: u64 = 0;
        let sk = lookup(context.cast(), &tuple);
        if !sk.is_null() {
            bpf_sk_release(sk.cast());
            family = load32(sk, 4);
        }
        family
    }

    #[inline(never)]
    fn err_modify_sk_pointer(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let tuple = [0_u8; 36];
        let mut sk = lookup(context.cast(), &tuple);
        if !sk.is_null() {
            sk = sk.wrapping_add(80);
            bpf_sk_release(sk.cast());
        }
        0
    }

    #[inline(never)]
    fn err_modify_sk_or_null_pointer(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let tuple = [0_u8; 36];
        let mut sk = lookup(context.cast(), &tuple);
        sk = sk.wrapping_add(80);
        if !sk.is_null() {
            bpf_sk_release(sk.cast());
        }
        0
    }

    #[inline(never)]
    fn err_no_release(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let tuple = [0_u8; 36];
        lookup(context.cast(), &tuple);
        0
    }

    #[inline(never)]
    fn err_release_twice(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let tuple = [0_u8; 36];
        let sk = lookup(context.cast(), &tuple);
        bpf_sk_release(sk.cast());
        bpf_sk_release(sk.cast());
        0
    }

    #[inline(never)]
    fn err_release_unchecked(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let tuple = [0_u8; 36];
        let sk = lookup(context.cast(), &tuple);
        bpf_sk_release(sk.cast());
        0
    }

    #[inline(never)]
    fn lookup_no_release(context: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) {
        global();
        let tuple = [0_u8; 36];
        lookup(context.cast(), &tuple);
    }

    #[inline(never)]
    fn err_no_release_subcall(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        lookup_no_release(context.cast());
        0
    }

    pending!(sk_lookup_success, sk_lookup_success_simple => [LinuxSafe, XDP]);

    breaks!(
        err_use_after_free,
        err_modify_sk_pointer,
        err_modify_sk_or_null_pointer,
        err_no_release,
        err_release_twice,
        err_release_unchecked,
        err_no_release_subcall,
        => [LinuxSafe, XDP]
    );
};
