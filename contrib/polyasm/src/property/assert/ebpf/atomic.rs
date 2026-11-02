//! Atomics: add, and, or, xor, exchange and compare-exchange in the plain
//! and the `BPF_FETCH` forms at 4 and 8 bytes, the values they answer and the
//! upper halves they zero, the bounds the kernel carries through them, the
//! registers and pointers they take, the load-acquire and store-release
//! instructions, and the pointer types the kernel ends an atomic on.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `verifier/atomic_and.c`: "BPF_ATOMIC_AND without fetch", "BPF_ATOMIC_AND
//!   with fetch", "BPF_ATOMIC_AND with fetch 32bit", "BPF_ATOMIC_AND with fetch
//!   - r0 as source reg".
//! - `verifier/atomic_bounds.c`: "BPF_ATOMIC bounds propagation, mem->reg".
//! - `verifier/atomic_cmpxchg.c`: "atomic compare-and-exchange smoketest -
//!   64bit", "... - 32bit", "Can't use cmpxchg on uninit src reg", "BPF_W
//!   cmpxchg should zero top 32 bits", "Dest pointer in r0 - fail", "Dest
//!   pointer in r0 - succeed", "... succeed, check 2" to "... succeed, check
//!   5".
//! - `verifier/atomic_fetch_add.c`: "BPF_ATOMIC_FETCH_ADD smoketest - 64bit",
//!   "... - 32bit", "Can't use ATM_FETCH_ADD on frame pointer", "... on uninit
//!   src reg", "... on uninit dst reg", "... on kernel memory".
//! - `verifier/atomic_fetch.c`: the four "address leakage of (map ptr & -1)"
//!   programs and the thirty `__ATOMIC_FETCH_OP_TEST` programs.
//! - `verifier/atomic_invalid.c`: the twelve `__INVALID_ATOMIC_ACCESS_TEST`
//!   programs.
//! - `verifier/atomic_or.c`: "BPF_ATOMIC OR without fetch", "BPF_ATOMIC OR with
//!   fetch", "BPF_ATOMIC OR with fetch 32bit", "BPF_W atomic_fetch_or should
//!   zero top 32 bits".
//! - `verifier/atomic_xchg.c`: "atomic exchange smoketest - 64bit", "... -
//!   32bit".
//! - `verifier/atomic_xor.c`: "BPF_ATOMIC XOR without fetch", "BPF_ATOMIC XOR
//!   with fetch", "BPF_ATOMIC XOR with fetch 32bit".
//! - `progs/verifier_xadd.c`: `xadd_w_check_unaligned_stack`,
//!   `xadd_w_check_unaligned_map`, `xadd_w_check_unaligned_pkt`,
//!   `src_dst_got_mangled_1`, `src_dst_got_mangled_2`.
//! - `progs/verifier_load_acquire.c`: `load_acquire_8`, `load_acquire_16`,
//!   `load_acquire_32`, `load_acquire_64`,
//!   `load_acquire_with_uninitialized_src_reg`,
//!   `load_acquire_with_non_pointer_src_reg`, `load_acquire_misaligned`,
//!   `load_acquire_from_ctx_pointer`, `load_acquire_ctx_same_dst_src`,
//!   `load_acquire_from_pkt_pointer`, `load_acquire_from_flow_keys_pointer`,
//!   `load_acquire_from_sock_pointer`,
//!   `load_acquire_from_rdonly_untrusted_mem`, `load_acquire_with_invalid_reg`,
//!   `dummy_test`.
//! - `progs/verifier_store_release.c`: `store_release_8`, `store_release_16`,
//!   `store_release_32`, `store_release_64`,
//!   `store_release_with_uninitialized_src_reg`,
//!   `store_release_with_uninitialized_dst_reg`,
//!   `store_release_with_non_pointer_dst_reg`, `store_release_misaligned`,
//!   `store_release_to_ctx_pointer`, `store_release_to_pkt_pointer`,
//!   `store_release_to_flow_keys_pointer`, `store_release_to_sock_pointer`,
//!   `store_release_leak_pointer_to_stack`,
//!   `store_release_leak_pointer_to_map`, `store_release_with_invalid_reg`,
//!   `dummy_test`.
//! - `progs/atomics.c`, with the verdict `prog_tests/atomics.c` states on
//!   `atomics_lskel__load`: `add`, `sub`, `and`, `or`, `xor`, `cmpxchg`,
//!   `xchg`.
//! - `progs/atomic_bounds.c`, with the verdict `prog_tests/atomic_bounds.c`
//!   states on `atomic_bounds__open_and_load`: `sub`.
//!
//! The family gathers, below `3rd/ubpf/custom_tests`, the atomic of the uBPF
//! suite: `srcs/ubpf_test_atomic_validate.cc` with
//! `data/ubpf_test_atomic_validate.input`.
//!
//! A program of the suite the kernel judges too reads twice, as the module
//! doc of the eBPF checks states: the uBPF reading under the name of the
//! program carries the eBPF verdict, and the kernel reading under the same
//! name plus `_kernel` opens with the `struct __sk_buff` of
//! `BPF_PROG_TYPE_SOCKET_FILTER`, holds the same instructions and carries the
//! Kernel Safe and Express Data Path verdicts.
//!
//! The family gathers, below the kernel tree, the `INTERNAL` programs of
//! `tests[]` of `lib/test_bpf.c` that run an atomic on the frame (the four
//! programs of `BPF_ATOMIC_OP_TEST1` to `BPF_ATOMIC_OP_TEST4` for each
//! operation and width, the `BPF_ATOMIC` compare-and-exchange rows, `Atomic_*:
//! no clobbering` and `ATOMIC_*: src preserved in zext`), each under its
//! description in snake case, with the reading the module doc of the eBPF
//! checks gives these programs, and the programs its `.fill_helper`
//! functions write for the atomics: the 4092 additions of `__bpf_fill_stxdw`
//! and every operand magnitude of each atomic (`__bpf_fill_atomic64`,
//! `__bpf_fill_atomic32`, `bpf_fill_cmpxchg64`, `bpf_fill_cmpxchg32`).

use core::sync::atomic::{AtomicI32, AtomicI64};
use core::{
    convert::identity,
    sync::atomic::{
        AtomicU8, AtomicU16, AtomicU32, AtomicU64,
        Ordering::{Acquire, Relaxed, Release, SeqCst},
    },
};

use super::*;

/// `verifier/atomic_and.c:1` to `:100`, "BPF_ATOMIC_AND without fetch",
/// "with fetch", "with fetch 32bit" and "with fetch - r0 as source reg":
/// `0x110 & 0x011` leaves `0x010` in the slot, the fetching forms answer the
/// old `0x110` into the source register, and the non-fetching form leaves
/// `r1` at `0x011`; each program returns 0 where every value matches (`r0 =
/// -1 + 1` for the 32-bit form). `.result = ACCEPT`: the kernel loads each
/// program for both loaders.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_and_without_fetch(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val = AtomicU64::new(0x110);
        let r1: u64 = 0x011;
        val.fetch_and(r1, Relaxed);
        let r0 = val.load(Relaxed);
        if r0 != 0x010 {
            return 2;
        }
        let mut r0: u64 = 0;
        if r1 != 0x011 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn bpf_atomic_and_with_fetch(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 123;
        let val = AtomicU64::new(0x110);
        let mut r1: u64 = 0x011;
        r1 = val.fetch_and(r1, SeqCst);
        if r1 != 0x110 {
            return 3;
        }
        r1 = val.load(Relaxed);
        if r1 != 0x010 {
            let _r1: u64 = 2;
            return r0;
        }
        if r0 != 123 {
            r0 = 1;
            return r0;
        }
        0
    }

    #[inline(never)]
    fn bpf_atomic_and_with_fetch_32bit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        r0 = r0.wrapping_sub(1);
        let val = AtomicU32::new(0x110);
        let mut r1 = u64::from(0x011_u32);
        r1 = u64::from(val.fetch_and(low32(r1), SeqCst));
        if low32(r1) != 0x110 {
            return u64::from(3_u32);
        }
        r1 = u64::from(val.load(Relaxed));
        if low32(r1) != 0x010 {
            let _r1 = u64::from(2_u32);
            return r0;
        }
        r0.wrapping_add(1)
    }

    #[inline(never)]
    fn bpf_atomic_and_with_fetch_r0_as_source_reg(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val = AtomicU64::new(0x110);
        let mut r0: u64 = 0x011;
        r0 = val.fetch_and(r0, SeqCst);
        if r0 != 0x110 {
            return 3;
        }
        let r1 = val.load(Relaxed);
        if r1 != 0x010 {
            let _r1: u64 = 2;
            return r0;
        }
        0
    }

    holds!(
        bpf_atomic_and_without_fetch,
        bpf_atomic_and_with_fetch,
        bpf_atomic_and_with_fetch_32bit,
        bpf_atomic_and_with_fetch_r0_as_source_reg,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/atomic_or.c:1` to `:102` and `verifier/atomic_xor.c:1` to
/// `:77`, the `or` and `xor` forms of the four `and` programs ("BPF_ATOMIC
/// OR without fetch", "with fetch", "with fetch 32bit", "BPF_ATOMIC XOR
/// without fetch", "with fetch", "with fetch 32bit"): `0x110 | 0x011` leaves
/// `0x111` and `0x110 ^ 0x011` leaves `0x101`; and "BPF_W atomic_fetch_or
/// should zero top 32 bits": a 4-byte `fetch_or` of 2 into the low half of
/// the 8-byte slot holding `U64_MAX` answers `0x00000000FFFFFFFF`.
/// `.result = ACCEPT`: the kernel loads each program for both loaders.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_or_without_fetch(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val = AtomicU64::new(0x110);
        let r1: u64 = 0x011;
        val.fetch_or(r1, Relaxed);
        let r0 = val.load(Relaxed);
        if r0 != 0x111 {
            return 2;
        }
        let mut r0: u64 = 0;
        if r1 != 0x011 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn bpf_atomic_or_with_fetch(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 123;
        let val = AtomicU64::new(0x110);
        let mut r1: u64 = 0x011;
        r1 = val.fetch_or(r1, SeqCst);
        if r1 != 0x110 {
            return 3;
        }
        r1 = val.load(Relaxed);
        if r1 != 0x111 {
            let _r1: u64 = 2;
            return r0;
        }
        if r0 != 123 {
            r0 = 1;
            return r0;
        }
        0
    }

    #[inline(never)]
    fn bpf_atomic_or_with_fetch_32bit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        r0 = r0.wrapping_sub(1);
        let val = AtomicU32::new(0x110);
        let mut r1 = u64::from(0x011_u32);
        r1 = u64::from(val.fetch_or(low32(r1), SeqCst));
        if low32(r1) != 0x110 {
            return u64::from(3_u32);
        }
        r1 = u64::from(val.load(Relaxed));
        if low32(r1) != 0x111 {
            let _r1 = u64::from(2_u32);
            return r0;
        }
        r0.wrapping_add(1)
    }

    #[inline(never)]
    fn bpf_w_atomic_fetch_or_should_zero_top_32_bits(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r1: u64 = 0;
        r1 = r1.wrapping_sub(1);
        let mut val: u64 = r1;
        // SAFETY: the 4-byte atomic addresses the low half of the 8-byte
        // aligned slot `val`.
        let half = unsafe { AtomicU32::from_ptr((&raw mut val).cast::<u32>()) };
        let r1 = u64::from(half.fetch_or(2, SeqCst));
        let mut r2: u64 = 1;
        r2 <<= 32;
        r2 = r2.wrapping_sub(1);
        if r2 != r1 {
            return r1;
        }
        u64::from(0_u32)
    }

    #[inline(never)]
    fn bpf_atomic_xor_without_fetch(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val = AtomicU64::new(0x110);
        let r1: u64 = 0x011;
        val.fetch_xor(r1, Relaxed);
        let r0 = val.load(Relaxed);
        if r0 != 0x101 {
            return 2;
        }
        let mut r0: u64 = 0;
        if r1 != 0x011 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn bpf_atomic_xor_with_fetch(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 123;
        let val = AtomicU64::new(0x110);
        let mut r1: u64 = 0x011;
        r1 = val.fetch_xor(r1, SeqCst);
        if r1 != 0x110 {
            return 3;
        }
        r1 = val.load(Relaxed);
        if r1 != 0x101 {
            let _r1: u64 = 2;
            return r0;
        }
        if r0 != 123 {
            r0 = 1;
            return r0;
        }
        0
    }

    #[inline(never)]
    fn bpf_atomic_xor_with_fetch_32bit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        r0 = r0.wrapping_sub(1);
        let val = AtomicU32::new(0x110);
        let mut r1 = u64::from(0x011_u32);
        r1 = u64::from(val.fetch_xor(low32(r1), SeqCst));
        if low32(r1) != 0x110 {
            return u64::from(3_u32);
        }
        r1 = u64::from(val.load(Relaxed));
        if low32(r1) != 0x101 {
            let _r1 = u64::from(2_u32);
            return r0;
        }
        r0.wrapping_add(1)
    }

    holds!(
        bpf_atomic_or_without_fetch,
        bpf_atomic_or_with_fetch,
        bpf_atomic_or_with_fetch_32bit,
        bpf_w_atomic_fetch_or_should_zero_top_32_bits,
        bpf_atomic_xor_without_fetch,
        bpf_atomic_xor_with_fetch,
        bpf_atomic_xor_with_fetch_32bit,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/atomic_bounds.c:1`, "BPF_ATOMIC bounds propagation, mem->reg":
/// `fetch_add` of 1 on the slot holding 0 answers 0, so the jump onto itself
/// (`if r1 != 0 goto -1`) stands on a dead path. `.result = ACCEPT`,
/// `.result_unpriv = REJECT`, `.errstr_unpriv = "back-edge"`: the kernel
/// ends the load for the unprivileged loader, which takes no backward
/// jump.
///
/// The unprivileged loader reads as
/// `bpf_atomic_bounds_propagation_mem_reg_unprivileged`: the kernel ends the
/// load for it.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bounds_propagation_mem_reg(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        let a = AtomicU64::new(r0);
        let mut r1: u64 = 1;
        r1 = a.fetch_add(r1, SeqCst);
        if r1 != 0 {
            loop {}
        }
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bounds_propagation_mem_reg_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let r0: u64 = 0;
        let a = AtomicU64::new(r0);
        let mut r1: u64 = 1;
        r1 = a.fetch_add(r1, SeqCst);
        if r1 != 0 {
            loop {}
        }
        r0
    }

    pending!(bpf_atomic_bounds_propagation_mem_reg => [LinuxSafe, XDP]);
    breaks!(
        bpf_atomic_bounds_propagation_mem_reg_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/atomic_xchg.c:1` and `:24`, "atomic exchange smoketest - 64bit"
/// and "- 32bit": exchanging 4 into the slot holding 3 answers 3 and leaves
/// 4. `.result = ACCEPT`: the kernel loads both programs for both loaders.
const _: () = {
    #[inline(never)]
    fn atomic_exchange_smoketest_64bit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val = AtomicU64::new(3);
        let mut r1: u64 = 4;
        r1 = val.swap(r1, SeqCst);
        if r1 != 3 {
            return 1;
        }
        let r0 = val.load(Relaxed);
        if r0 != 4 {
            return 2;
        }
        0
    }

    #[inline(never)]
    fn atomic_exchange_smoketest_32bit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val = AtomicU32::new(3);
        let mut r1 = u64::from(4_u32);
        r1 = u64::from(val.swap(low32(r1), SeqCst));
        if low32(r1) != 3 {
            return u64::from(1_u32);
        }
        let r0 = u64::from(val.load(Relaxed));
        if low32(r0) != 4 {
            return u64::from(2_u32);
        }
        u64::from(0_u32)
    }

    holds!(
        atomic_exchange_smoketest_64bit,
        atomic_exchange_smoketest_32bit,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/atomic_cmpxchg.c:1` to `:96`, "atomic compare-and-exchange
/// smoketest - 64bit" and "- 32bit", "Can't use cmpxchg on uninit src reg"
/// and "BPF_W cmpxchg should zero top 32 bits": comparing 2 with the slot
/// holding 3 answers 3 and keeps 3, comparing 3 answers 3 and stores 4; the
/// third program takes the unwritten `r2` as the new value; a 4-byte
/// compare-exchange on the low half of the slot holding `U64_MAX` answers
/// `0x00000000FFFFFFFF`. `.result = ACCEPT` for the first, second and
/// fourth, `.result = REJECT`, `.errstr = "!read_ok"` for the third: the
/// kernel loads three programs and ends the load of the third for both
/// loaders.
const _: () = {
    #[inline(never)]
    fn atomic_compare_and_exchange_smoketest_64bit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val = AtomicU64::new(3);
        let r1: u64 = 4;
        let r0: u64 = 2;
        let r0 = val
            .compare_exchange(r0, r1, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        if r0 != 3 {
            return 2;
        }
        let r0 = val.load(Relaxed);
        if r0 != 3 {
            return 3;
        }
        let r1: u64 = 4;
        let r0: u64 = 3;
        let r0 = val
            .compare_exchange(r0, r1, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        if r0 != 3 {
            return 4;
        }
        let r0 = val.load(Relaxed);
        if r0 != 4 {
            return 5;
        }
        0
    }

    #[inline(never)]
    fn atomic_compare_and_exchange_smoketest_32bit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val = AtomicU32::new(3);
        let r1: u32 = 4;
        let r0: u32 = 2;
        let r0 = val
            .compare_exchange(r0, r1, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        if r0 != 3 {
            return u64::from(2_u32);
        }
        let r0 = val.load(Relaxed);
        if r0 != 3 {
            return u64::from(3_u32);
        }
        let r1: u32 = 4;
        let r0: u32 = 3;
        let r0 = val
            .compare_exchange(r0, r1, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        if r0 != 3 {
            return u64::from(4_u32);
        }
        let r0 = val.load(Relaxed);
        if r0 != 4 {
            return u64::from(5_u32);
        }
        u64::from(0_u32)
    }

    #[inline(never)]
    fn can_t_use_cmpxchg_on_uninit_src_reg(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _val = AtomicU64::new(3);
        let _r0: u64 = 3;
        ended()
    }

    #[inline(never)]
    fn bpf_w_cmpxchg_should_zero_top_32_bits(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 0;
        r0 = r0.wrapping_sub(1);
        let mut val: u64 = r0;
        // SAFETY: the 4-byte atomic addresses the low half of the 8-byte
        // aligned slot `val`.
        let half = unsafe { AtomicU32::from_ptr((&raw mut val).cast::<u32>()) };
        let r1 = u64::from(1_u32);
        let r0 = u64::from(
            half.compare_exchange(low32(r0), low32(r1), SeqCst, SeqCst)
                .unwrap_or_else(identity),
        );
        let mut r1: u64 = 1;
        r1 <<= 32;
        r1 = r1.wrapping_sub(1);
        if r0 != r1 {
            return u64::from(1_u32);
        }
        u64::from(0_u32)
    }

    holds!(
        atomic_compare_and_exchange_smoketest_64bit,
        atomic_compare_and_exchange_smoketest_32bit,
        bpf_w_cmpxchg_should_zero_top_32_bits,
        => [LinuxSafe, XDP]
    );
    breaks!(can_t_use_cmpxchg_on_uninit_src_reg => [LinuxSafe, XDP]);
};

/// `verifier/atomic_cmpxchg.c:97` to `:235`, "Dest pointer in r0 - fail",
/// "- succeed" and "- succeed, check 2" to "check 5": the compare-exchange
/// takes the frame pointer in `r0` as the expected value against the slot
/// holding 0 or the frame pointer itself (spilled whole, or its low 32 bits
/// through `w0 = w10`), with 0, 1 or the frame pointer `r5` as the new
/// value, at 8 or 4 bytes; the succeeding forms load through the answer at
/// `r0 - 8` or read the slot back. `.result = ACCEPT` with `.result_unpriv
/// = REJECT`, `.errstr_unpriv = "R0 leaks addr into mem"` (`"R10 partial
/// copy of pointer"` for check 4) for the first three and check 4;
/// `.result = REJECT` with `.errstr = "invalid size of register fill"` for
/// check 3 and `.errstr = "R0 invalid mem access"` for check 5: the kernel
/// ends each load for at least one loader.
///
/// The unprivileged loader reads as `dest_pointer_in_r0_fail_unprivileged`,
/// `dest_pointer_in_r0_succeed_unprivileged`,
/// `dest_pointer_in_r0_succeed_check_2_unprivileged`,
/// `dest_pointer_in_r0_succeed_check_3_unprivileged`,
/// `dest_pointer_in_r0_succeed_check_4_unprivileged` and
/// `dest_pointer_in_r0_succeed_check_5_unprivileged`: the kernel ends the loads
/// for it.
const _: () = {
    #[inline(never)]
    fn dest_pointer_in_r0_fail(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val = AtomicU64::new(0);
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r0 = address(r10);
        let r1: u64 = 1;
        let r0 = val
            .compare_exchange(r0, r1, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        if r0 != 0 {
            return 1;
        }
        0
    }

    #[inline(never)]
    fn dest_pointer_in_r0_fail_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let val = AtomicU64::new(0);
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r0 = address(r10);
        let r1: u64 = 1;
        let r0 = val
            .compare_exchange(r0, r1, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        if r0 != 0 {
            return 1;
        }
        0
    }

    #[inline(never)]
    fn dest_pointer_in_r0_succeed(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val = AtomicU64::new(0);
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r0 = address(r10);
        val.store(r0, Relaxed);
        let r1: u64 = 0;
        let r0 = val
            .compare_exchange(r0, r1, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        let _r1 = load64(core::ptr::with_exposed_provenance(offset(r0)), -8);
        0
    }

    #[inline(never)]
    fn dest_pointer_in_r0_succeed_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let val = AtomicU64::new(0);
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r0 = address(r10);
        val.store(r0, Relaxed);
        let r1: u64 = 0;
        let r0 = val
            .compare_exchange(r0, r1, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        let _r1 = load64(core::ptr::with_exposed_provenance(offset(r0)), -8);
        0
    }

    #[inline(never)]
    fn dest_pointer_in_r0_succeed_check_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val = AtomicU64::new(0);
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r0 = address(r10);
        val.store(r0, Relaxed);
        let r5 = address(r10);
        let r0 = val
            .compare_exchange(r0, r5, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        let _r1 = load64(core::ptr::with_exposed_provenance(offset(r0)), -8);
        0
    }

    #[inline(never)]
    fn dest_pointer_in_r0_succeed_check_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let val = AtomicU64::new(0);
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r0 = address(r10);
        val.store(r0, Relaxed);
        let r5 = address(r10);
        let r0 = val
            .compare_exchange(r0, r5, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        let _r1 = load64(core::ptr::with_exposed_provenance(offset(r0)), -8);
        0
    }

    #[inline(never)]
    fn dest_pointer_in_r0_succeed_check_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut val: u64 = 0;
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r0 = address(r10);
        val = r0;
        let r5 = address(r10);
        // SAFETY: the 4-byte atomic addresses the low half of the 8-byte
        // aligned slot `val`.
        let half = unsafe { AtomicU32::from_ptr((&raw mut val).cast::<u32>()) };
        let _r0 = half
            .compare_exchange(low32(r0), low32(r5), SeqCst, SeqCst)
            .unwrap_or_else(identity);
        0
    }

    #[inline(never)]
    fn dest_pointer_in_r0_succeed_check_3_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut val: u64 = 0;
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r0 = address(r10);
        val = r0;
        let r5 = address(r10);
        // SAFETY: the 4-byte atomic addresses the low half of the 8-byte
        // aligned slot `val`.
        let half = unsafe { AtomicU32::from_ptr((&raw mut val).cast::<u32>()) };
        let _r0 = half
            .compare_exchange(low32(r0), low32(r5), SeqCst, SeqCst)
            .unwrap_or_else(identity);
        0
    }

    #[inline(never)]
    fn dest_pointer_in_r0_succeed_check_4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val = AtomicU32::new(0);
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r0 = low32(address(r10));
        val.store(r0, Relaxed);
        let r5 = low32(address(r10));
        let _r0 = val
            .compare_exchange(r0, r5, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        let _r1 = val.load(Relaxed);
        0
    }

    #[inline(never)]
    fn dest_pointer_in_r0_succeed_check_4_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let val = AtomicU32::new(0);
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r0 = low32(address(r10));
        val.store(r0, Relaxed);
        let r5 = low32(address(r10));
        let _r0 = val
            .compare_exchange(r0, r5, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        let _r1 = val.load(Relaxed);
        0
    }

    #[inline(never)]
    fn dest_pointer_in_r0_succeed_check_5(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val = AtomicU32::new(0);
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r0 = low32(address(r10));
        val.store(r0, Relaxed);
        let r5 = low32(address(r10));
        let _r0 = val
            .compare_exchange(r0, r5, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        ended()
    }

    #[inline(never)]
    fn dest_pointer_in_r0_succeed_check_5_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let val = AtomicU32::new(0);
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r0 = low32(address(r10));
        val.store(r0, Relaxed);
        let r5 = low32(address(r10));
        let _r0 = val
            .compare_exchange(r0, r5, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        ended()
    }

    pending!(
        dest_pointer_in_r0_fail,
        dest_pointer_in_r0_succeed_check_4,
        => [LinuxSafe, XDP]
    );
    pending!(
        dest_pointer_in_r0_succeed,
        dest_pointer_in_r0_succeed_check_2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        dest_pointer_in_r0_fail_unprivileged,
        dest_pointer_in_r0_succeed_unprivileged,
        dest_pointer_in_r0_succeed_check_2_unprivileged,
        dest_pointer_in_r0_succeed_check_3,
        dest_pointer_in_r0_succeed_check_3_unprivileged,
        dest_pointer_in_r0_succeed_check_4_unprivileged,
        dest_pointer_in_r0_succeed_check_5,
        dest_pointer_in_r0_succeed_check_5_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/atomic_fetch_add.c:1` to `:106`, "BPF_ATOMIC_FETCH_ADD
/// smoketest - 64bit" and "- 32bit": `fetch_add` of 1 on the slot holding 3
/// answers 3 and leaves 4; "Can't use ATM_FETCH_ADD on frame pointer", "...
/// on uninit src reg", "... on uninit dst reg": the atomic answers into
/// `r10`, or takes the unwritten `r2` as its source or destination; "...
/// on kernel memory": the `fentry` program of `bpf_fentry_test7` adds 1 at
/// its first argument, a pointer to a kernel struct. `.result = ACCEPT` for
/// the two smoketests, `.result = REJECT` with `.errstr = "frame pointer is
/// read only"`, `"!read_ok"` (twice) and `"only read is supported"` for the
/// other four: the kernel loads the smoketests and ends the load of the
/// rest.
///
/// The unprivileged loader reads as
/// `can_t_use_atm_fetch_add_on_frame_pointer_unprivileged`: the kernel ends the
/// load for it.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_fetch_add_smoketest_64bit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        let val = AtomicU64::new(3);
        let mut r1: u64 = 1;
        r1 = val.fetch_add(r1, SeqCst);
        if r1 != 3 {
            return 1;
        }
        let r1 = val.load(Relaxed);
        if r1 != 4 {
            return 2;
        }
        r0
    }

    #[inline(never)]
    fn bpf_atomic_fetch_add_smoketest_32bit(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r0: u64 = 0;
        let val = AtomicU32::new(3);
        let mut r1 = u64::from(1_u32);
        r1 = u64::from(val.fetch_add(low32(r1), SeqCst));
        if r1 != 3 {
            return 1;
        }
        let r1 = u64::from(val.load(Relaxed));
        if r1 != 4 {
            return 2;
        }
        r0
    }

    #[inline(never)]
    fn can_t_use_atm_fetch_add_on_frame_pointer(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        let _val = AtomicU64::new(3);
        ended()
    }

    #[inline(never)]
    fn can_t_use_atm_fetch_add_on_frame_pointer_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let _r0: u64 = 0;
        let _val = AtomicU64::new(3);
        ended()
    }

    #[inline(never)]
    fn can_t_use_atm_fetch_add_on_uninit_src_reg(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        let _val = AtomicU64::new(3);
        ended()
    }

    #[inline(never)]
    fn can_t_use_atm_fetch_add_on_uninit_dst_reg(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn can_t_use_atm_fetch_add_on_kernel_memory(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let arg0 = kernel_pointer::<u64>(load64(
            core::ptr::from_ref(context).cast::<u8>(),
            0,
        ))
        .cast_mut();
        let r2 = arg0;
        let r3: u64 = 1;
        // SAFETY: `r2` names the kernel struct the first argument of
        // `bpf_fentry_test7` points to.
        unsafe { AtomicU64::from_ptr(r2) }.fetch_add(r3, SeqCst);
        0
    }

    holds!(
        bpf_atomic_fetch_add_smoketest_64bit,
        bpf_atomic_fetch_add_smoketest_32bit,
        => [LinuxSafe, XDP]
    );
    breaks!(
        can_t_use_atm_fetch_add_on_frame_pointer,
        can_t_use_atm_fetch_add_on_frame_pointer_unprivileged,
        can_t_use_atm_fetch_add_on_uninit_src_reg,
        can_t_use_atm_fetch_add_on_uninit_dst_reg,
        can_t_use_atm_fetch_add_on_kernel_memory,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/atomic_fetch.c:1` to `:84`, "atomic dw/fetch and address
/// leakage of (map ptr & -1) via stack slot", "... via returned value", and
/// the `w` forms: the map pointer of the 48-byte array spilled at `r10 - 8`
/// passes `fetch_and` with `-1`, and the slot (or the answer) reaches the
/// value of a lookup of the same map as data; the 4-byte forms take the low
/// half of the spilled pointer. `.result = ACCEPT`, `.result_unpriv =
/// REJECT`, `.errstr_unpriv = "leaking pointer from stack off -8"` for the
/// 8-byte forms; `.result = REJECT`, `.errstr = "invalid size of register
/// fill"` for the 4-byte forms: the kernel ends each load for at least one
/// loader.
///
/// The unprivileged loader reads as
/// `atomic_dw_fetch_and_address_leakage_of_map_ptr_1_via_stack_slot_unprivileged`
/// and
/// `atomic_dw_fetch_and_address_leakage_of_map_ptr_1_via_returned_value_unprivileged`:
/// the kernel ends both loads for it.
const _: () = {
    static MAP_ARRAY_48B: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 48, 1, 0);

    #[inline(never)]
    fn atomic_dw_fetch_and_address_leakage_of_map_ptr_1_via_stack_slot(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let r1: u64 = i64::from(-1_i32).cast_unsigned();
        let _r8 = map_array_48b;
        let r9 = map_array_48b;
        let slot = AtomicU64::new(address(r9));
        let _r1 = slot.fetch_and(r1, SeqCst);
        let r9 = slot.load(Relaxed);
        slot.store(0, Relaxed);
        if let Some(value) = value {
            store64(value.as_mut_ptr(), 0, r9);
        }
        0
    }

    #[inline(never)]
    fn atomic_dw_fetch_and_address_leakage_of_map_ptr_1_via_stack_slot_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let r1: u64 = i64::from(-1_i32).cast_unsigned();
        let _r8 = map_array_48b;
        let r9 = map_array_48b;
        let slot = AtomicU64::new(address(r9));
        let _r1 = slot.fetch_and(r1, SeqCst);
        let r9 = slot.load(Relaxed);
        slot.store(0, Relaxed);
        if let Some(value) = value {
            store64(value.as_mut_ptr(), 0, r9);
        }
        0
    }

    #[inline(never)]
    fn atomic_dw_fetch_and_address_leakage_of_map_ptr_1_via_returned_value(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let r1: u64 = i64::from(-1_i32).cast_unsigned();
        let _r8 = map_array_48b;
        let r9 = map_array_48b;
        let slot = AtomicU64::new(address(r9));
        let r1 = slot.fetch_and(r1, SeqCst);
        let r9 = r1;
        slot.store(0, Relaxed);
        if let Some(value) = value {
            store64(value.as_mut_ptr(), 0, r9);
        }
        0
    }

    #[inline(never)]
    fn atomic_dw_fetch_and_address_leakage_of_map_ptr_1_via_returned_value_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let r1: u64 = i64::from(-1_i32).cast_unsigned();
        let _r8 = map_array_48b;
        let r9 = map_array_48b;
        let slot = AtomicU64::new(address(r9));
        let r1 = slot.fetch_and(r1, SeqCst);
        let r9 = r1;
        slot.store(0, Relaxed);
        if let Some(value) = value {
            store64(value.as_mut_ptr(), 0, r9);
        }
        0
    }

    #[inline(never)]
    fn atomic_w_fetch_and_address_leakage_of_map_ptr_1_via_stack_slot(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let r1: u64 = i64::from(-1_i32).cast_unsigned();
        let _r8 = map_array_48b;
        let r9 = map_array_48b;
        let mut slot: u64 = address(r9);
        // SAFETY: the 4-byte atomic addresses the low half of the 8-byte
        // aligned slot.
        let half =
            unsafe { AtomicU32::from_ptr((&raw mut slot).cast::<u32>()) };
        let _r1 = half.fetch_and(low32(r1), SeqCst);
        let r9 = slot;
        slot = 0;
        let _ = slot;
        if let Some(value) = value {
            store64(value.as_mut_ptr(), 0, r9);
        }
        0
    }

    #[inline(never)]
    fn atomic_w_fetch_and_address_leakage_of_map_ptr_1_via_returned_value(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let r1: u64 = i64::from(-1_i32).cast_unsigned();
        let _r8 = map_array_48b;
        let r9 = map_array_48b;
        let mut slot: u64 = address(r9);
        // SAFETY: the 4-byte atomic addresses the low half of the 8-byte
        // aligned slot.
        let half =
            unsafe { AtomicU32::from_ptr((&raw mut slot).cast::<u32>()) };
        let r1 = u64::from(half.fetch_and(low32(r1), SeqCst));
        let r9 = r1;
        slot = 0;
        let _ = slot;
        if let Some(value) = value {
            store64(value.as_mut_ptr(), 0, r9);
        }
        0
    }

    pending!(
        atomic_dw_fetch_and_address_leakage_of_map_ptr_1_via_stack_slot,
        atomic_dw_fetch_and_address_leakage_of_map_ptr_1_via_returned_value,
        => [LinuxSafe, XDP]
    );
    breaks!(
        atomic_dw_fetch_and_address_leakage_of_map_ptr_1_via_stack_slot_unprivileged,
        atomic_dw_fetch_and_address_leakage_of_map_ptr_1_via_returned_value_unprivileged,
        atomic_w_fetch_and_address_leakage_of_map_ptr_1_via_stack_slot,
        atomic_w_fetch_and_address_leakage_of_map_ptr_1_via_returned_value,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/atomic_fetch.c:85` to `:151`, the thirty
/// `__ATOMIC_FETCH_OP_TEST` programs ("atomic fetch BPF_ADD | BPF_FETCH,
/// src=BPF_REG_2 dst=BPF_REG_2" and the other register pairs and
/// operations, the description spelling `dst_reg` on both sides): the slot
/// at `r10 - 8` holding `operand1` (1 or `0x010`) passes `fetch_add` of 2,
/// `fetch_and`, `fetch_or`, `fetch_xor` or `xchg` of `0x011` through a copy
/// of `r10`, the answer equals `operand1` and the slot reads back the
/// expected value (3, `0x010`, `0x011`, `0x001`, `0x011`); the register pair
/// (`r1`/`r2`, `r0`/`r1`, `r1`/`r0`, `r2`/`r3`, `r4`/`r5`, `r9`/`r8`) leaves
/// the reading the same. `.result = ACCEPT`: the kernel loads each program
/// for both loaders.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro fetch($($name:ident: $operand1:literal, $op:ident, $operand2:literal, $expect:literal;)+) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let val = AtomicU64::new($operand1);
                let old = val.$op($operand2, SeqCst);
                if old != $operand1 {
                    return 1;
                }
                let r1 = val.load(Relaxed);
                if r1 != $expect {
                    return 2;
                }
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    fetch! {
        atomic_fetch_bpf_add_bpf_fetch_src_bpf_reg_2_dst_bpf_reg_2: 1, fetch_add, 2, 3;
        atomic_fetch_bpf_add_bpf_fetch_src_bpf_reg_1_dst_bpf_reg_1: 1, fetch_add, 2, 3;
        atomic_fetch_bpf_add_bpf_fetch_src_bpf_reg_0_dst_bpf_reg_0: 1, fetch_add, 2, 3;
        atomic_fetch_bpf_add_bpf_fetch_src_bpf_reg_3_dst_bpf_reg_3: 1, fetch_add, 2, 3;
        atomic_fetch_bpf_add_bpf_fetch_src_bpf_reg_5_dst_bpf_reg_5: 1, fetch_add, 2, 3;
        atomic_fetch_bpf_add_bpf_fetch_src_bpf_reg_8_dst_bpf_reg_8: 1, fetch_add, 2, 3;
        atomic_fetch_bpf_and_bpf_fetch_src_bpf_reg_2_dst_bpf_reg_2: 0x010, fetch_and, 0x011, 0x010;
        atomic_fetch_bpf_and_bpf_fetch_src_bpf_reg_1_dst_bpf_reg_1: 0x010, fetch_and, 0x011, 0x010;
        atomic_fetch_bpf_and_bpf_fetch_src_bpf_reg_0_dst_bpf_reg_0: 0x010, fetch_and, 0x011, 0x010;
        atomic_fetch_bpf_and_bpf_fetch_src_bpf_reg_3_dst_bpf_reg_3: 0x010, fetch_and, 0x011, 0x010;
        atomic_fetch_bpf_and_bpf_fetch_src_bpf_reg_5_dst_bpf_reg_5: 0x010, fetch_and, 0x011, 0x010;
        atomic_fetch_bpf_and_bpf_fetch_src_bpf_reg_8_dst_bpf_reg_8: 0x010, fetch_and, 0x011, 0x010;
        atomic_fetch_bpf_or_bpf_fetch_src_bpf_reg_2_dst_bpf_reg_2: 0x010, fetch_or, 0x011, 0x011;
        atomic_fetch_bpf_or_bpf_fetch_src_bpf_reg_1_dst_bpf_reg_1: 0x010, fetch_or, 0x011, 0x011;
        atomic_fetch_bpf_or_bpf_fetch_src_bpf_reg_0_dst_bpf_reg_0: 0x010, fetch_or, 0x011, 0x011;
        atomic_fetch_bpf_or_bpf_fetch_src_bpf_reg_3_dst_bpf_reg_3: 0x010, fetch_or, 0x011, 0x011;
        atomic_fetch_bpf_or_bpf_fetch_src_bpf_reg_5_dst_bpf_reg_5: 0x010, fetch_or, 0x011, 0x011;
        atomic_fetch_bpf_or_bpf_fetch_src_bpf_reg_8_dst_bpf_reg_8: 0x010, fetch_or, 0x011, 0x011;
        atomic_fetch_bpf_xor_bpf_fetch_src_bpf_reg_2_dst_bpf_reg_2: 0x010, fetch_xor, 0x011, 0x001;
        atomic_fetch_bpf_xor_bpf_fetch_src_bpf_reg_1_dst_bpf_reg_1: 0x010, fetch_xor, 0x011, 0x001;
        atomic_fetch_bpf_xor_bpf_fetch_src_bpf_reg_0_dst_bpf_reg_0: 0x010, fetch_xor, 0x011, 0x001;
        atomic_fetch_bpf_xor_bpf_fetch_src_bpf_reg_3_dst_bpf_reg_3: 0x010, fetch_xor, 0x011, 0x001;
        atomic_fetch_bpf_xor_bpf_fetch_src_bpf_reg_5_dst_bpf_reg_5: 0x010, fetch_xor, 0x011, 0x001;
        atomic_fetch_bpf_xor_bpf_fetch_src_bpf_reg_8_dst_bpf_reg_8: 0x010, fetch_xor, 0x011, 0x001;
        atomic_fetch_bpf_xchg_src_bpf_reg_2_dst_bpf_reg_2: 0x010, swap, 0x011, 0x011;
        atomic_fetch_bpf_xchg_src_bpf_reg_1_dst_bpf_reg_1: 0x010, swap, 0x011, 0x011;
        atomic_fetch_bpf_xchg_src_bpf_reg_0_dst_bpf_reg_0: 0x010, swap, 0x011, 0x011;
        atomic_fetch_bpf_xchg_src_bpf_reg_3_dst_bpf_reg_3: 0x010, swap, 0x011, 0x011;
        atomic_fetch_bpf_xchg_src_bpf_reg_5_dst_bpf_reg_5: 0x010, swap, 0x011, 0x011;
        atomic_fetch_bpf_xchg_src_bpf_reg_8_dst_bpf_reg_8: 0x010, swap, 0x011, 0x011;
    }
};

/// `verifier/atomic_invalid.c:1` to `:25`, the twelve
/// `__INVALID_ATOMIC_ACCESS_TEST` programs ("atomic BPF_ADD access through
/// non-pointer " for `BPF_ADD`, `BPF_ADD | BPF_FETCH` (each listed twice),
/// `BPF_AND`, `BPF_AND | BPF_FETCH`, `BPF_OR`, `BPF_OR | BPF_FETCH`,
/// `BPF_XOR`, `BPF_XOR | BPF_FETCH`, `BPF_XCHG` and `BPF_CMPXCHG`): `r0 =
/// 1; r1 = 0`, then the 8-byte atomic at `r1 - 8`, through a scalar.
/// `.result = REJECT`, `.errstr = "R1 invalid mem access 'scalar'"`: the
/// kernel ends each load; the second listing of a description spells its
/// own block.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro invalid($($name:ident),+ $(,)?) {
        $(
            const _: () = {
                #[inline(never)]
                fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                    let _r0: u64 = 1;
                    let _r1: u64 = 0;
                    ended()
                }

                breaks!($name => [LinuxSafe, XDP]);
            };
        )+
    }

    invalid!(
        atomic_bpf_add_access_through_non_pointer,
        atomic_bpf_add_bpf_fetch_access_through_non_pointer,
        atomic_bpf_add_access_through_non_pointer,
        atomic_bpf_add_bpf_fetch_access_through_non_pointer,
        atomic_bpf_and_access_through_non_pointer,
        atomic_bpf_and_bpf_fetch_access_through_non_pointer,
        atomic_bpf_or_access_through_non_pointer,
        atomic_bpf_or_bpf_fetch_access_through_non_pointer,
        atomic_bpf_xor_access_through_non_pointer,
        atomic_bpf_xor_bpf_fetch_access_through_non_pointer,
        atomic_bpf_xchg_access_through_non_pointer,
        atomic_bpf_cmpxchg_access_through_non_pointer,
    );
};

/// `progs/verifier_xadd.c:15` to `:53`, "xadd/w check unaligned stack",
/// "xadd/w check unaligned map" and "xadd/w check unaligned pkt": a 4-byte
/// atomic add at `r10 - 7`, at offset 3 of the 8-byte `map_hash_8b` value, and
/// at offsets 1 and 2 of the packet past the check that 8 bytes stand.
/// `SEC("tc") __failure __msg("misaligned stack access off")`,
/// `__msg("misaligned value access off")` and `SEC("xdp") __failure
/// __msg("BPF_ATOMIC stores into R2 pkt is not allowed")`: the kernel ends
/// each load.
const _: () = {
    #[inline(never)]
    fn xadd_w_check_unaligned_stack(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let r0: u64 = 1;
        let _val = AtomicU64::new(r0);
        ended()
    }

    #[inline(never)]
    fn xadd_w_check_unaligned_map(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(_value) = value else {
            return 0;
        };
        let _r1: u64 = 1;
        ended()
    }

    #[inline(never)]
    fn xadd_w_check_unaligned_pkt(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
    ) -> u64 {
        let r3 = packet.len();
        let r2 = packet.as_mut_ptr();
        if 8 >= r3 {
            return 99;
        }
        let r0: u64 = 1;
        store32(r2, 0, 0);
        store32(r2, 3, 0);
        // SAFETY: each atomic addresses 4 bytes of the 8 the check opens.
        unsafe {
            AtomicU32::from_ptr(r2.wrapping_add(1).cast::<u32>())
                .fetch_add(low32(r0), Relaxed);
            AtomicU32::from_ptr(r2.wrapping_add(2).cast::<u32>())
                .fetch_add(low32(r0), Relaxed);
        }
        load32(r2, 1)
    }

    breaks!(
        xadd_w_check_unaligned_stack,
        xadd_w_check_unaligned_map,
        xadd_w_check_unaligned_pkt,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_xadd.c:82` and `:103`, "xadd/w check whether src/dst got
/// mangled, 1" and "2": `r0 = 1` stored at `r10 - 8` (8 or 4 bytes) takes
/// two atomic adds of `r0`, which leave `r0` and the copy of `r10` in place
/// and the slot at 3. `SEC("tc") __success __retval(3)`: the kernel loads
/// both programs.
const _: () = {
    #[inline(never)]
    fn src_dst_got_mangled_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let r0: u64 = 1;
        let r6 = r0;
        let val = AtomicU64::new(r0);
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r7 = r10;
        val.fetch_add(r0, Relaxed);
        val.fetch_add(r0, Relaxed);
        if r6 != r0 || r7 != r10 {
            return 42;
        }
        val.load(Relaxed)
    }

    #[inline(never)]
    fn src_dst_got_mangled_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let r0: u64 = 1;
        let r6 = r0;
        let val = AtomicU32::new(low32(r0));
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r7 = r10;
        val.fetch_add(low32(r0), Relaxed);
        val.fetch_add(low32(r0), Relaxed);
        if r6 != r0 || r7 != r10 {
            return 42;
        }
        u64::from(val.load(Relaxed))
    }

    holds!(src_dst_got_mangled_1, src_dst_got_mangled_2 => [LinuxSafe, XDP]);
};

/// `progs/verifier_load_acquire.c:12` to `:72` and
/// `progs/verifier_store_release.c:11` to `:71`, "load-acquire, 8-bit" to
/// "64-bit" and "store-release, 8-bit" to "64-bit": a plain store of `0xfe`,
/// `0xfedc`, `0xfedcba09` or `0xfedcba0987654321` read back by a
/// load-acquire, and a store-release of `0x12`, `0x1234`, `0x12345678` or
/// `0x1234567890abcdef` read back by a plain load, each at the top of the
/// frame, return 0 where the value matches. `__success __success_unpriv
/// __retval(0)`: the kernel loads each program for both loaders.
///
/// The unprivileged loader reads as `load_acquire_8_unprivileged`,
/// `load_acquire_16_unprivileged`, `load_acquire_32_unprivileged`,
/// `load_acquire_64_unprivileged`, `store_release_8_unprivileged`,
/// `store_release_16_unprivileged`, `store_release_32_unprivileged` and
/// `store_release_64_unprivileged`: the kernel loads the programs for it.
const _: () = {
    #[inline(never)]
    fn load_acquire_8(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0;
        let r1 = u64::from(0xfe_u32);
        let slot = AtomicU8::new(0);
        slot.store(low8(r1), Relaxed);
        let r2 = u64::from(slot.load(Acquire));
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn load_acquire_8_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0;
        let r1 = u64::from(0xfe_u32);
        let slot = AtomicU8::new(0);
        slot.store(low8(r1), Relaxed);
        let r2 = u64::from(slot.load(Acquire));
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn load_acquire_16(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0;
        let r1 = u64::from(0xfedc_u32);
        let slot = AtomicU16::new(0);
        slot.store(low16(r1), Relaxed);
        let r2 = u64::from(slot.load(Acquire));
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn load_acquire_16_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0;
        let r1 = u64::from(0xfedc_u32);
        let slot = AtomicU16::new(0);
        slot.store(low16(r1), Relaxed);
        let r2 = u64::from(slot.load(Acquire));
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn load_acquire_32(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0;
        let r1 = u64::from(0xfedcba09_u32);
        let slot = AtomicU32::new(0);
        slot.store(low32(r1), Relaxed);
        let r2 = u64::from(slot.load(Acquire));
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn load_acquire_32_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0;
        let r1 = u64::from(0xfedcba09_u32);
        let slot = AtomicU32::new(0);
        slot.store(low32(r1), Relaxed);
        let r2 = u64::from(slot.load(Acquire));
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn load_acquire_64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 0xfedcba0987654321;
        let slot = AtomicU64::new(0);
        slot.store(r1, Relaxed);
        let r2 = slot.load(Acquire);
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn load_acquire_64_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0;
        let r1: u64 = 0xfedcba0987654321;
        let slot = AtomicU64::new(0);
        slot.store(r1, Relaxed);
        let r2 = slot.load(Acquire);
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn store_release_8(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0;
        let r1 = u64::from(0x12_u32);
        let slot = AtomicU8::new(0);
        slot.store(low8(r1), Release);
        let r2 = u64::from(slot.load(Relaxed));
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn store_release_8_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0;
        let r1 = u64::from(0x12_u32);
        let slot = AtomicU8::new(0);
        slot.store(low8(r1), Release);
        let r2 = u64::from(slot.load(Relaxed));
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn store_release_16(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0;
        let r1 = u64::from(0x1234_u32);
        let slot = AtomicU16::new(0);
        slot.store(low16(r1), Release);
        let r2 = u64::from(slot.load(Relaxed));
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn store_release_16_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0;
        let r1 = u64::from(0x1234_u32);
        let slot = AtomicU16::new(0);
        slot.store(low16(r1), Release);
        let r2 = u64::from(slot.load(Relaxed));
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn store_release_32(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0;
        let r1 = u64::from(0x12345678_u32);
        let slot = AtomicU32::new(0);
        slot.store(low32(r1), Release);
        let r2 = u64::from(slot.load(Relaxed));
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn store_release_32_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0;
        let r1 = u64::from(0x12345678_u32);
        let slot = AtomicU32::new(0);
        slot.store(low32(r1), Release);
        let r2 = u64::from(slot.load(Relaxed));
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn store_release_64(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        let mut r0: u64 = 0;
        let r1: u64 = 0x1234567890abcdef;
        let slot = AtomicU64::new(0);
        slot.store(r1, Release);
        let r2 = slot.load(Relaxed);
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn store_release_64_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 0;
        let r1: u64 = 0x1234567890abcdef;
        let slot = AtomicU64::new(0);
        slot.store(r1, Release);
        let r2 = slot.load(Relaxed);
        if r2 != r1 {
            r0 = 1;
        }
        r0
    }

    holds!(
        load_acquire_32,
        load_acquire_32_unprivileged,
        load_acquire_64,
        load_acquire_64_unprivileged,
        store_release_32,
        store_release_32_unprivileged,
        store_release_64,
        store_release_64_unprivileged,
        load_acquire_8,
        load_acquire_8_unprivileged,
        load_acquire_16,
        load_acquire_16_unprivileged,
        store_release_8,
        store_release_8_unprivileged,
        store_release_16,
        store_release_16_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_load_acquire.c:92` to `:121` and `:252`, and
/// `progs/verifier_store_release.c:91` to `:135` and `:275`, the encodings
/// and registers the kernel ends wherever they stand: a load-acquire or
/// store-release through the unwritten `r2` (as source or destination),
/// through the scalar `r1 = 0`, at the misaligned `r10 - 5` (4 bytes), and
/// through register 15. `__failure __failure_unpriv` with `__msg("R2
/// !read_ok")`, `__msg("R1 invalid mem access 'scalar'")`,
/// `__msg("misaligned stack access off")` and `__msg("R15 is invalid")`:
/// the kernel ends each load for both loaders. Each row names the body of
/// the privileged loader and the body of the unprivileged loader.
///
/// The unprivileged loader reads as the nine `_unprivileged` bodies: the
/// kernel ends the loads for it.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro ends($($name:ident / $unprivileged:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                ended()
            }

            #[inline(never)]
            fn $unprivileged(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                unprivileged();
                ended()
            }
        )+
    }

    ends!(
        load_acquire_with_uninitialized_src_reg
            / load_acquire_with_uninitialized_src_reg_unprivileged,
        load_acquire_with_non_pointer_src_reg
            / load_acquire_with_non_pointer_src_reg_unprivileged,
        load_acquire_misaligned / load_acquire_misaligned_unprivileged,
        load_acquire_with_invalid_reg
            / load_acquire_with_invalid_reg_unprivileged,
        store_release_with_uninitialized_src_reg
            / store_release_with_uninitialized_src_reg_unprivileged,
        store_release_with_uninitialized_dst_reg
            / store_release_with_uninitialized_dst_reg_unprivileged,
        store_release_with_non_pointer_dst_reg
            / store_release_with_non_pointer_dst_reg_unprivileged,
        store_release_misaligned / store_release_misaligned_unprivileged,
        store_release_with_invalid_reg
            / store_release_with_invalid_reg_unprivileged,
    );

    breaks!(
        load_acquire_with_uninitialized_src_reg,
        load_acquire_with_uninitialized_src_reg_unprivileged,
        load_acquire_with_non_pointer_src_reg,
        load_acquire_with_non_pointer_src_reg_unprivileged,
        load_acquire_misaligned,
        load_acquire_misaligned_unprivileged,
        load_acquire_with_invalid_reg,
        load_acquire_with_invalid_reg_unprivileged,
        store_release_with_uninitialized_src_reg,
        store_release_with_uninitialized_src_reg_unprivileged,
        store_release_with_uninitialized_dst_reg,
        store_release_with_uninitialized_dst_reg_unprivileged,
        store_release_with_non_pointer_dst_reg,
        store_release_with_non_pointer_dst_reg_unprivileged,
        store_release_misaligned,
        store_release_misaligned_unprivileged,
        store_release_with_invalid_reg,
        store_release_with_invalid_reg_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_load_acquire.c:138` to `:225`, the load-acquires through
/// the pointers the kernel takes no atomic on: 1 byte at the context of a
/// socket program, 4 bytes at the context copied into `r6` (the same
/// register as destination), 1 byte at the packet past the check that 8
/// bytes stand, 1 byte at `flow_keys`, 1 byte at `family` (offset 4) of the
/// `struct bpf_sock` of an `sk_reuseport` program, and 8 bytes through
/// `bpf_rdonly_cast(&val, 0)`. `__failure` with `__msg("BPF_ATOMIC loads
/// from R1 ctx is not allowed")`, `"... R6 ctx ..."`, `"... R2 pkt ..."`,
/// `"... R2 flow_keys ..."`, `"... R2 sock ..."` and
/// `"... R{{[0-9]+}} rdonly_untrusted_mem ..."`: the kernel ends each load.
///
/// The unprivileged loader reads as
/// `load_acquire_from_ctx_pointer_unprivileged` and
/// `load_acquire_ctx_same_dst_src_unprivileged`: the kernel ends both loads for
/// it.
const _: () = {
    #[inline(never)]
    fn load_acquire_from_ctx_pointer(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_mut(context).cast::<u8>();
        // SAFETY: the load-acquire reads 1 byte at the context.
        u64::from(unsafe { AtomicU8::from_ptr(context) }.load(Acquire))
    }

    #[inline(never)]
    fn load_acquire_from_ctx_pointer_unprivileged(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_mut(context).cast::<u8>();
        // SAFETY: the load-acquire reads 1 byte at the context.
        u64::from(unsafe { AtomicU8::from_ptr(context) }.load(Acquire))
    }

    #[inline(never)]
    fn load_acquire_ctx_same_dst_src(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_mut(context).cast::<u8>();
        let r6 = context;
        // SAFETY: the load-acquire reads 4 bytes at the context.
        let _r6 =
            unsafe { AtomicU32::from_ptr(r6.cast::<u32>()) }.load(Acquire);
        0
    }

    #[inline(never)]
    fn load_acquire_ctx_same_dst_src_unprivileged(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_mut(context).cast::<u8>();
        let r6 = context;
        // SAFETY: the load-acquire reads 4 bytes at the context.
        let _r6 =
            unsafe { AtomicU32::from_ptr(r6.cast::<u32>()) }.load(Acquire);
        0
    }

    #[inline(never)]
    fn load_acquire_from_pkt_pointer(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
    ) -> u64 {
        let r3 = packet.len();
        let r2 = packet.as_mut_ptr();
        if 8 < r3 {
            // SAFETY: the load-acquire reads 1 byte of the 8 the check
            // opens.
            let _r0 = unsafe { AtomicU8::from_ptr(r2) }.load(Acquire);
        }
        0
    }

    #[inline(never)]
    fn load_acquire_from_flow_keys_pointer(
        context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
    ) -> u64 {
        let r2 = kernel_pointer::<BpfFlowKeys>(load64(
            core::ptr::from_ref(context).cast::<u8>(),
            144,
        ))
        .cast_mut()
        .cast::<u8>();
        // SAFETY: the load-acquire reads 1 byte at `flow_keys`.
        u64::from(unsafe { AtomicU8::from_ptr(r2) }.load(Acquire))
    }

    #[inline(never)]
    fn load_acquire_from_sock_pointer(
        context: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT,
        >,
    ) -> u64 {
        let r2 = kernel_pointer::<Socket>(load64(
            core::ptr::from_ref(context).cast::<u8>(),
            40,
        ))
        .cast_mut()
        .cast::<u8>();
        // SAFETY: the load-acquire reads 1 byte at `family` of the socket.
        u64::from(
            unsafe { AtomicU8::from_ptr(r2.wrapping_add(4)) }.load(Acquire),
        )
    }

    #[inline(never)]
    fn load_acquire_from_rdonly_untrusted_mem(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let val: u64 = 0;
        let p = bpf_rdonly_cast((&raw const val).cast(), 0);
        let r1 = p.cast_mut();
        // SAFETY: the load-acquire reads 8 bytes at the cast of `val`.
        let _r0 =
            unsafe { AtomicU64::from_ptr(r1.cast::<u64>()) }.load(Acquire);
        0
    }

    breaks!(
        load_acquire_from_ctx_pointer,
        load_acquire_from_ctx_pointer_unprivileged,
        load_acquire_ctx_same_dst_src,
        load_acquire_ctx_same_dst_src_unprivileged,
        load_acquire_from_pkt_pointer,
        load_acquire_from_flow_keys_pointer,
        load_acquire_from_sock_pointer,
        load_acquire_from_rdonly_untrusted_mem,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_store_release.c:151` to `:209`, the store-releases of `w0
/// = 0` through the pointers the kernel takes no atomic or no write on: 1
/// byte at `cb[0]` (offset 48) of the context of a socket program, 1 byte at
/// the packet past the check that 8 bytes stand, 1 byte at `flow_keys`, and
/// 1 byte at the socket of an `sk_reuseport` program. `__failure
/// __failure_unpriv __msg("BPF_ATOMIC stores into R1 ctx is not allowed")`,
/// `__failure __msg("BPF_ATOMIC stores into R2 pkt is not allowed")`,
/// `__msg("BPF_ATOMIC stores into R2 flow_keys is not allowed")` and
/// `__msg("R2 cannot write into sock")`: the kernel ends each load.
///
/// The unprivileged loader reads as
/// `store_release_to_ctx_pointer_unprivileged`: the kernel ends the load for
/// it.
const _: () = {
    #[inline(never)]
    fn store_release_to_ctx_pointer(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_mut(context).cast::<u8>();
        let r0 = u64::from(0_u32);
        // SAFETY: the store-release writes 1 byte at `cb[0]` of the context.
        unsafe { AtomicU8::from_ptr(context.wrapping_add(48)) }
            .store(low8(r0), Release);
        r0
    }

    #[inline(never)]
    fn store_release_to_ctx_pointer_unprivileged(
        context: &mut SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_mut(context).cast::<u8>();
        let r0 = u64::from(0_u32);
        // SAFETY: the store-release writes 1 byte at `cb[0]` of the context.
        unsafe { AtomicU8::from_ptr(context.wrapping_add(48)) }
            .store(low8(r0), Release);
        r0
    }

    #[inline(never)]
    fn store_release_to_pkt_pointer(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        packet: &mut [u8],
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r3 = packet.len();
        let r2 = packet.as_mut_ptr();
        if 8 < r3 {
            // SAFETY: the store-release writes 1 byte of the 8 the check
            // opens.
            unsafe { AtomicU8::from_ptr(r2) }.store(low8(r0), Release);
        }
        0
    }

    #[inline(never)]
    fn store_release_to_flow_keys_pointer(
        context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r2 = kernel_pointer::<BpfFlowKeys>(load64(
            core::ptr::from_ref(context).cast::<u8>(),
            144,
        ))
        .cast_mut()
        .cast::<u8>();
        // SAFETY: the store-release writes 1 byte at `flow_keys`.
        unsafe { AtomicU8::from_ptr(r2) }.store(low8(r0), Release);
        r0
    }

    #[inline(never)]
    fn store_release_to_sock_pointer(
        context: &SkReuseportMd<
            BPF_PROG_TYPE_SK_REUSEPORT,
            BPF_SK_REUSEPORT_SELECT,
        >,
    ) -> u64 {
        let r0 = u64::from(0_u32);
        let r2 = kernel_pointer::<Socket>(load64(
            core::ptr::from_ref(context).cast::<u8>(),
            40,
        ))
        .cast_mut()
        .cast::<u8>();
        // SAFETY: the store-release writes 1 byte at the socket.
        unsafe { AtomicU8::from_ptr(r2) }.store(low8(r0), Release);
        r0
    }

    breaks!(
        store_release_to_ctx_pointer,
        store_release_to_ctx_pointer_unprivileged,
        store_release_to_pkt_pointer,
        store_release_to_flow_keys_pointer,
        store_release_to_sock_pointer,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_store_release.c:226` and `:248`,
/// `store_release_leak_pointer_to_stack` ("store-release, leak pointer to
/// stack") and `store_release_leak_pointer_to_map` ("... to map"): a
/// store-release of the context pointer into the slot `r10 - 8`, and into
/// the value of the 8-byte `map_hash_8b` past its null check. `__success
/// __success_unpriv __retval(0)` and `__success __retval(0)
/// __failure_unpriv __msg_unpriv("R6 leaks addr into map")`: the kernel
/// loads the first program for both loaders and ends the load of the
/// second for the unprivileged loader.
///
/// The unprivileged loader reads as
/// `store_release_leak_pointer_to_stack_unprivileged` and
/// `store_release_leak_pointer_to_map_unprivileged`: the kernel loads
/// `store_release_leak_pointer_to_stack` and ends
/// `store_release_leak_pointer_to_map` for it.
const _: () = {
    #[inline(never)]
    fn store_release_leak_pointer_to_stack(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let slot = AtomicU64::new(0);
        slot.store(address(context), Release);
        0
    }

    #[inline(never)]
    fn store_release_leak_pointer_to_stack_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let slot = AtomicU64::new(0);
        slot.store(address(context), Release);
        0
    }

    #[inline(never)]
    fn store_release_leak_pointer_to_map(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let _key: u64 = 0;
        if let Some(value) = value {
            // SAFETY: the store-release writes the 8 bytes of the value.
            unsafe { AtomicU64::from_ptr(value.as_mut_ptr().cast::<u64>()) }
                .store(address(r6), Release);
        }
        0
    }

    #[inline(never)]
    fn store_release_leak_pointer_to_map_unprivileged(
        context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        unprivileged();
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let _key: u64 = 0;
        if let Some(value) = value {
            // SAFETY: the store-release writes the 8 bytes of the value.
            unsafe { AtomicU64::from_ptr(value.as_mut_ptr().cast::<u64>()) }
                .store(address(r6), Release);
        }
        0
    }

    pending!(
        store_release_leak_pointer_to_stack,
        store_release_leak_pointer_to_map,
        => [LinuxSafe, XDP]
    );
    pending!(store_release_leak_pointer_to_stack_unprivileged => [LinuxSafe, XDP]);
    breaks!(store_release_leak_pointer_to_map_unprivileged => [LinuxSafe, XDP]);
};

/// `progs/atomics.c:23` and `:49`, `add` and `sub`: each `raw_tp/sys_enter`
/// program returns 0 where the global `pid` differs from the upper half of
/// `bpf_get_current_pid_tgid()`, then fetches and adds 2 to (subtracts 2
/// from) the 64-bit global `add64_value` (`sub64_value`), the 32-bit global
/// `add32_value` (`sub32_value`) and the frame slot `add_stack_value`
/// (`sub_stack_value`) holding 1, storing each old value into its `_result`
/// global and the slot into `add_stack_value_copy` (`sub_stack_value_copy`),
/// and adds 2 to (subtracts 2 from) `add_noreturn_value`
/// (`sub_noreturn_value`) with the plain atomic, returning 0. The globals of
/// `__sync_fetch_and_sub` hold `__s64` and `__s32`. `prog_tests/atomics.c`
/// states `ASSERT_OK(err, "atomics skeleton load")` on
/// `atomics_lskel__load`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn add(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid: &u32,
        pid_tgid: u64,
        add64_value: &AtomicU64,
        add64_result: &mut u64,
        add32_value: &AtomicU32,
        add32_result: &mut u32,
        add_stack_value_copy: &mut u64,
        add_stack_result: &mut u64,
        add_noreturn_value: &AtomicU64,
    ) -> u64 {
        if u64::from(*pid) != pid_tgid >> 32 {
            return 0;
        }
        let add_stack_value = AtomicU64::new(1);
        *add64_result = add64_value.fetch_add(2, SeqCst);
        *add32_result = add32_value.fetch_add(2, SeqCst);
        *add_stack_result = add_stack_value.fetch_add(2, SeqCst);
        *add_stack_value_copy = add_stack_value.load(Relaxed);
        add_noreturn_value.fetch_add(2, Relaxed);
        0
    }

    #[inline(never)]
    fn sub(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid: &u32,
        pid_tgid: u64,
        sub64_value: &AtomicI64,
        sub64_result: &mut i64,
        sub32_value: &AtomicI32,
        sub32_result: &mut i32,
        sub_stack_value_copy: &mut i64,
        sub_stack_result: &mut i64,
        sub_noreturn_value: &AtomicI64,
    ) -> u64 {
        if u64::from(*pid) != pid_tgid >> 32 {
            return 0;
        }
        let sub_stack_value = AtomicI64::new(1);
        *sub64_result = sub64_value.fetch_sub(2, SeqCst);
        *sub32_result = sub32_value.fetch_sub(2, SeqCst);
        *sub_stack_result = sub_stack_value.fetch_sub(2, SeqCst);
        *sub_stack_value_copy = sub_stack_value.load(Relaxed);
        sub_noreturn_value.fetch_sub(2, Relaxed);
        0
    }

    holds!(add, sub => [LinuxSafe, XDP]);
};

/// `progs/atomics.c:73`, `:94` and `:114`, `and`, `or` and `xor`: each
/// `raw_tp/sys_enter` program returns 0 where the global `pid` differs from
/// the upper half of `bpf_get_current_pid_tgid()`, then applies `&`, `|` or
/// `^` with `0x011ull << 32` to the 64-bit global holding `0x110ull << 32`
/// and with `0x011` to the 32-bit global holding `0x110`, storing each old
/// value into its `_result` global, and applies the plain atomic with `0x011ull
/// << 32` to the `_noreturn_value` global, returning 0.
/// `prog_tests/atomics.c` states `ASSERT_OK(err, "atomics skeleton load")`
/// on `atomics_lskel__load`: the kernel loads the three programs.
const _: () = {
    #[inline(never)]
    fn and(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid: &u32,
        pid_tgid: u64,
        and64_value: &AtomicU64,
        and64_result: &mut u64,
        and32_value: &AtomicU32,
        and32_result: &mut u32,
        and_noreturn_value: &AtomicU64,
    ) -> u64 {
        if u64::from(*pid) != pid_tgid >> 32 {
            return 0;
        }
        *and64_result = and64_value.fetch_and(0x011 << 32, SeqCst);
        *and32_result = and32_value.fetch_and(0x011, SeqCst);
        and_noreturn_value.fetch_and(0x011 << 32, Relaxed);
        0
    }

    #[inline(never)]
    fn or(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid: &u32,
        pid_tgid: u64,
        or64_value: &AtomicU64,
        or64_result: &mut u64,
        or32_value: &AtomicU32,
        or32_result: &mut u32,
        or_noreturn_value: &AtomicU64,
    ) -> u64 {
        if u64::from(*pid) != pid_tgid >> 32 {
            return 0;
        }
        *or64_result = or64_value.fetch_or(0x011 << 32, SeqCst);
        *or32_result = or32_value.fetch_or(0x011, SeqCst);
        or_noreturn_value.fetch_or(0x011 << 32, Relaxed);
        0
    }

    #[inline(never)]
    fn xor(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid: &u32,
        pid_tgid: u64,
        xor64_value: &AtomicU64,
        xor64_result: &mut u64,
        xor32_value: &AtomicU32,
        xor32_result: &mut u32,
        xor_noreturn_value: &AtomicU64,
    ) -> u64 {
        if u64::from(*pid) != pid_tgid >> 32 {
            return 0;
        }
        *xor64_result = xor64_value.fetch_xor(0x011 << 32, SeqCst);
        *xor32_result = xor32_value.fetch_xor(0x011, SeqCst);
        xor_noreturn_value.fetch_xor(0x011 << 32, Relaxed);
        0
    }

    holds!(and, or, xor => [LinuxSafe, XDP]);
};

/// `progs/atomics.c:135` and `:156`, `cmpxchg` and `xchg`: each
/// `raw_tp/sys_enter` program returns 0 where the global `pid` differs from
/// the upper half of `bpf_get_current_pid_tgid()`; `cmpxchg` compares the
/// 64-bit and the 32-bit global holding 1 with 0 (exchanging 3) and then
/// with 1 (exchanging 2), storing each old value into `_result_fail` and
/// `_result_succeed`, and `xchg` exchanges the frame values `val64` and
/// `val32`, both 2, into the globals holding 1, storing the old values into
/// `xchg64_result` and `xchg32_result`, each returning 0.
/// `prog_tests/atomics.c` states `ASSERT_OK(err, "atomics skeleton load")`
/// on `atomics_lskel__load`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn cmpxchg(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid: &u32,
        pid_tgid: u64,
        cmpxchg64_value: &AtomicU64,
        cmpxchg64_result_fail: &mut u64,
        cmpxchg64_result_succeed: &mut u64,
        cmpxchg32_value: &AtomicU32,
        cmpxchg32_result_fail: &mut u32,
        cmpxchg32_result_succeed: &mut u32,
    ) -> u64 {
        if u64::from(*pid) != pid_tgid >> 32 {
            return 0;
        }
        *cmpxchg64_result_fail = cmpxchg64_value
            .compare_exchange(0, 3, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        *cmpxchg64_result_succeed = cmpxchg64_value
            .compare_exchange(1, 2, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        *cmpxchg32_result_fail = cmpxchg32_value
            .compare_exchange(0, 3, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        *cmpxchg32_result_succeed = cmpxchg32_value
            .compare_exchange(1, 2, SeqCst, SeqCst)
            .unwrap_or_else(identity);
        0
    }

    #[inline(never)]
    fn xchg(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        pid: &u32,
        pid_tgid: u64,
        xchg64_value: &AtomicU64,
        xchg64_result: &mut u64,
        xchg32_value: &AtomicU32,
        xchg32_result: &mut u32,
    ) -> u64 {
        if u64::from(*pid) != pid_tgid >> 32 {
            return 0;
        }
        let val64: u64 = 2;
        let val32: u32 = 2;
        *xchg64_result = xchg64_value.swap(val64, SeqCst);
        *xchg32_result = xchg32_value.swap(val32, SeqCst);
        0
    }

    holds!(xchg => [LinuxSafe, XDP]);
    holds!(cmpxchg => [LinuxSafe, XDP]);
};

/// `progs/atomic_bounds.c:13`, `sub`: the `fentry` program of
/// `bpf_fentry_test1` fetches and adds 1 to the 4-byte frame slot `a`
/// holding 0, and loops on the answer `b` (`while (b) continue;`), which
/// the kernel tracks as 0, so the loop stands on a dead path; it returns 0.
/// `prog_tests/atomic_bounds.c` states `CHECK(!skel, "skel_load", "couldn't
/// load program\n")` on `atomic_bounds__open_and_load()`: the kernel loads
/// the program.
const _: () = {
    #[inline(never)]
    fn sub(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let a = AtomicI32::new(0);
        let b = a.fetch_add(1, SeqCst);
        while b != 0 {}
        0
    }

    holds!(sub => [LinuxSafe, XDP]);
};

/// `progs/verifier_load_acquire.c:268` and
/// `progs/verifier_store_release.c:291`, the two `dummy_test` programs ("Clang
/// version < 18, ENABLE_ATOMICS_TESTS not defined, and/or JIT doesn't support
/// load-acquire, use a dummy test" and "... store-release ..."): the program a
/// toolchain without the load-acquire and store-release instructions builds in
/// place of each file, returning 0. `__success`: the kernel loads both
/// programs.
const _: () = {
    #[inline(never)]
    fn dummy_test(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        0
    }

    holds!(dummy_test => [LinuxSafe, XDP]);
};

const _: () = {
    #[inline(never)]
    fn dummy_test(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
        0
    }

    holds!(dummy_test => [LinuxSafe, XDP]);
};

/// `3rd/ubpf/custom_tests/srcs/ubpf_test_atomic_validate.cc` with
/// `custom_tests/data/ubpf_test_atomic_validate.input`,
/// `atomic_validate`: `mov32 %r0, 0`, then the 64-bit atomic `0xdb` on
/// `[%r1+0]` with the immediate `0x42`, an operation outside add, or, and,
/// xor, exchange and compare-exchange, then `exit`. uBPF ends the load
/// (`Failed to load program: Invalid immediate value 66 for opcode DB.`,
/// `ubpf_is_valid_instruction`), and the kernel ends the same form (`BPF_ATOMIC
/// uses invalid atomic opcode 42`): both checkers end the load.
const _: () = {
    #[inline(never)]
    fn atomic_validate() -> u64 {
        let _r0 = u64::from(0_u32);
        ended()
    }

    #[inline(never)]
    fn atomic_validate_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0 = u64::from(0_u32);
        ended()
    }

    breaks!(atomic_validate => [EBPF]);
    breaks!(atomic_validate_kernel => [LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9136` to `:9144`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `BPF_ATOMIC`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9136`, "BPF_ATOMIC | BPF_W, BPF_ADD: Test: 0x12 + 0xab = 0xbd" (`{ { 0,
///   189 } }`): the kernel and uBPF load it.
/// - `:9137`, "BPF_ATOMIC | BPF_W, BPF_ADD: Test side effects, r10: 0x12 + 0xab
///   = 0xbd" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9138`, "BPF_ATOMIC | BPF_W, BPF_ADD: Test side effects, r0: 0x12 + 0xab
///   = 0xbd" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9139`, "BPF_ATOMIC | BPF_W, BPF_ADD: Test fetch: 0x12 + 0xab = 0xbd" (`{
///   { 0, 171 } }`): the kernel and uBPF load it.
/// - `:9141`, "BPF_ATOMIC | BPF_W, BPF_ADD | BPF_FETCH: Test: 0x12 + 0xab =
///   0xbd" (`{ { 0, 189 } }`): the kernel and uBPF load it.
/// - `:9142`, "BPF_ATOMIC | BPF_W, BPF_ADD | BPF_FETCH: Test side effects, r10:
///   0x12 + 0xab = 0xbd" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9143`, "BPF_ATOMIC | BPF_W, BPF_ADD | BPF_FETCH: Test side effects, r0:
///   0x12 + 0xab = 0xbd" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9144`, "BPF_ATOMIC | BPF_W, BPF_ADD | BPF_FETCH: Test fetch: 0x12 + 0xab
///   = 0xbd" (`{ { 0, 18 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_add_test_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r5: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_add(low32(r5), Relaxed);
        let r0 = u64::from(slot.load(Relaxed));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_add_test_side_effects_r10_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_add(low32(r0), Relaxed);
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_add_test_side_effects_r0_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_add(low32(r1), Relaxed);
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_add_test_fetch_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_add(low32(r3), Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r5: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r5 = u64::from(slot.fetch_add(low32(r5), SeqCst));
        let r0 = u64::from(slot.load(Relaxed));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r0 = u64::from(slot.fetch_add(low32(r0), SeqCst));
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r1 = u64::from(slot.fetch_add(low32(r1), SeqCst));
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_fetch_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let r3 = u64::from(slot.fetch_add(low32(r3), SeqCst));
        let r0 = u64::from(low32(r3));
        r0
    }

    holds!(
        bpf_atomic_bpf_w_bpf_add_test_0x12_0xab_0xbd,
        bpf_atomic_bpf_w_bpf_add_test_fetch_0x12_0xab_0xbd,
        bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_0x12_0xab_0xbd,
        bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_fetch_0x12_0xab_0xbd,
        => [EBPF, LinuxSafe, XDP]
    );
    pending!(
        bpf_atomic_bpf_w_bpf_add_test_side_effects_r10_0x12_0xab_0xbd,
        bpf_atomic_bpf_w_bpf_add_test_side_effects_r0_0x12_0xab_0xbd,
        bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbd,
        bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbd,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9146` to `:9157`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `BPF_ATOMIC`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9146`, "BPF_ATOMIC | BPF_DW, BPF_ADD: Test: 0x12 + 0xab = 0xbd" (`{ { 0,
///   189 } }`): the kernel and uBPF load it.
/// - `:9148`, "BPF_ATOMIC | BPF_DW, BPF_ADD: Test side effects, r0: 0x12 + 0xab
///   = 0xbd" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9149`, "BPF_ATOMIC | BPF_DW, BPF_ADD: Test fetch: 0x12 + 0xab = 0xbd"
///   (`{ { 0, 171 } }`): the kernel and uBPF load it.
/// - `:9151`, "BPF_ATOMIC | BPF_DW, BPF_ADD | BPF_FETCH: Test: 0x12 + 0xab =
///   0xbd" (`{ { 0, 189 } }`): the kernel and uBPF load it.
/// - `:9153`, "BPF_ATOMIC | BPF_DW, BPF_ADD | BPF_FETCH: Test side effects, r0:
///   0x12 + 0xab = 0xbd" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9154`, "BPF_ATOMIC | BPF_DW, BPF_ADD | BPF_FETCH: Test fetch: 0x12 +
///   0xab = 0xbd" (`{ { 0, 18 } }`): the kernel and uBPF load it.
/// - `:9156`, "BPF_ATOMIC | BPF_W, BPF_AND: Test: 0x12 & 0xab = 0x02" (`{ { 0,
///   2 } }`): the kernel and uBPF load it.
/// - `:9157`, "BPF_ATOMIC | BPF_W, BPF_AND: Test side effects, r10: 0x12 & 0xab
///   = 0x02" (`{ { 0, 0 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_add_test_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r5: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_add(r5, Relaxed);
        let r0 = slot.load(Relaxed);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_add_test_side_effects_r0_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_add(r1, Relaxed);
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_add_test_fetch_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_add(r3, Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r5: u64 = 171;
        slot.store(18, Relaxed);
        let _r5 = slot.fetch_add(r5, SeqCst);
        let r0 = slot.load(Relaxed);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 171;
        slot.store(18, Relaxed);
        let _r1 = slot.fetch_add(r1, SeqCst);
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_fetch_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        let r3 = slot.fetch_add(r3, SeqCst);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_and_test_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r5: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_and(low32(r5), Relaxed);
        let r0 = u64::from(slot.load(Relaxed));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_and_test_side_effects_r10_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_and(low32(r0), Relaxed);
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(
        bpf_atomic_bpf_dw_bpf_add_test_0x12_0xab_0xbd,
        bpf_atomic_bpf_dw_bpf_add_test_fetch_0x12_0xab_0xbd,
        bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_0x12_0xab_0xbd,
        bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_fetch_0x12_0xab_0xbd,
        bpf_atomic_bpf_w_bpf_and_test_0x12_0xab_0x02,
        => [EBPF, LinuxSafe, XDP]
    );
    pending!(
        bpf_atomic_bpf_dw_bpf_add_test_side_effects_r0_0x12_0xab_0xbd,
        bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbd,
        bpf_atomic_bpf_w_bpf_and_test_side_effects_r10_0x12_0xab_0x02,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9158` to `:9168`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `BPF_ATOMIC`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9158`, "BPF_ATOMIC | BPF_W, BPF_AND: Test side effects, r0: 0x12 & 0xab
///   = 0x02" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9159`, "BPF_ATOMIC | BPF_W, BPF_AND: Test fetch: 0x12 & 0xab = 0x02" (`{
///   { 0, 171 } }`): the kernel and uBPF load it.
/// - `:9161`, "BPF_ATOMIC | BPF_W, BPF_AND | BPF_FETCH: Test: 0x12 & 0xab =
///   0x02" (`{ { 0, 2 } }`): the kernel and uBPF load it.
/// - `:9162`, "BPF_ATOMIC | BPF_W, BPF_AND | BPF_FETCH: Test side effects, r10:
///   0x12 & 0xab = 0x02" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9163`, "BPF_ATOMIC | BPF_W, BPF_AND | BPF_FETCH: Test side effects, r0:
///   0x12 & 0xab = 0x02" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9164`, "BPF_ATOMIC | BPF_W, BPF_AND | BPF_FETCH: Test fetch: 0x12 & 0xab
///   = 0x02" (`{ { 0, 18 } }`): the kernel and uBPF load it.
/// - `:9166`, "BPF_ATOMIC | BPF_DW, BPF_AND: Test: 0x12 & 0xab = 0x02" (`{ { 0,
///   2 } }`): the kernel and uBPF load it.
/// - `:9168`, "BPF_ATOMIC | BPF_DW, BPF_AND: Test side effects, r0: 0x12 & 0xab
///   = 0x02" (`{ { 0, 0 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_and_test_side_effects_r0_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_and(low32(r1), Relaxed);
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_and_test_fetch_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_and(low32(r3), Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r5: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r5 = u64::from(slot.fetch_and(low32(r5), SeqCst));
        let r0 = u64::from(slot.load(Relaxed));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_side_effects_r10_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r0 = u64::from(slot.fetch_and(low32(r0), SeqCst));
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_side_effects_r0_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r1 = u64::from(slot.fetch_and(low32(r1), SeqCst));
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_fetch_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let r3 = u64::from(slot.fetch_and(low32(r3), SeqCst));
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_and_test_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r5: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_and(r5, Relaxed);
        let r0 = slot.load(Relaxed);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_and_test_side_effects_r0_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_and(r1, Relaxed);
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(
        bpf_atomic_bpf_w_bpf_and_test_fetch_0x12_0xab_0x02,
        bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_0x12_0xab_0x02,
        bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_fetch_0x12_0xab_0x02,
        bpf_atomic_bpf_dw_bpf_and_test_0x12_0xab_0x02,
        => [EBPF, LinuxSafe, XDP]
    );
    pending!(
        bpf_atomic_bpf_w_bpf_and_test_side_effects_r0_0x12_0xab_0x02,
        bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_side_effects_r10_0x12_0xab_0x02,
        bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_side_effects_r0_0x12_0xab_0x02,
        bpf_atomic_bpf_dw_bpf_and_test_side_effects_r0_0x12_0xab_0x02,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9169` to `:9179`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `BPF_ATOMIC`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9169`, "BPF_ATOMIC | BPF_DW, BPF_AND: Test fetch: 0x12 & 0xab = 0x02"
///   (`{ { 0, 171 } }`): the kernel and uBPF load it.
/// - `:9171`, "BPF_ATOMIC | BPF_DW, BPF_AND | BPF_FETCH: Test: 0x12 & 0xab =
///   0x02" (`{ { 0, 2 } }`): the kernel and uBPF load it.
/// - `:9173`, "BPF_ATOMIC | BPF_DW, BPF_AND | BPF_FETCH: Test side effects, r0:
///   0x12 & 0xab = 0x02" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9174`, "BPF_ATOMIC | BPF_DW, BPF_AND | BPF_FETCH: Test fetch: 0x12 &
///   0xab = 0x02" (`{ { 0, 18 } }`): the kernel and uBPF load it.
/// - `:9176`, "BPF_ATOMIC | BPF_W, BPF_OR: Test: 0x12 | 0xab = 0xbb" (`{ { 0,
///   187 } }`): the kernel and uBPF load it.
/// - `:9177`, "BPF_ATOMIC | BPF_W, BPF_OR: Test side effects, r10: 0x12 | 0xab
///   = 0xbb" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9178`, "BPF_ATOMIC | BPF_W, BPF_OR: Test side effects, r0: 0x12 | 0xab =
///   0xbb" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9179`, "BPF_ATOMIC | BPF_W, BPF_OR: Test fetch: 0x12 | 0xab = 0xbb" (`{
///   { 0, 171 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_and_test_fetch_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_and(r3, Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r5: u64 = 171;
        slot.store(18, Relaxed);
        let _r5 = slot.fetch_and(r5, SeqCst);
        let r0 = slot.load(Relaxed);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_side_effects_r0_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 171;
        slot.store(18, Relaxed);
        let _r1 = slot.fetch_and(r1, SeqCst);
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_fetch_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        let r3 = slot.fetch_and(r3, SeqCst);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_or_test_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r5: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_or(low32(r5), Relaxed);
        let r0 = u64::from(slot.load(Relaxed));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_or_test_side_effects_r10_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_or(low32(r0), Relaxed);
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_or_test_side_effects_r0_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_or(low32(r1), Relaxed);
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_or_test_fetch_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_or(low32(r3), Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    holds!(
        bpf_atomic_bpf_dw_bpf_and_test_fetch_0x12_0xab_0x02,
        bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_0x12_0xab_0x02,
        bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_fetch_0x12_0xab_0x02,
        bpf_atomic_bpf_w_bpf_or_test_0x12_0xab_0xbb,
        bpf_atomic_bpf_w_bpf_or_test_fetch_0x12_0xab_0xbb,
        => [EBPF, LinuxSafe, XDP]
    );
    pending!(
        bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_side_effects_r0_0x12_0xab_0x02,
        bpf_atomic_bpf_w_bpf_or_test_side_effects_r10_0x12_0xab_0xbb,
        bpf_atomic_bpf_w_bpf_or_test_side_effects_r0_0x12_0xab_0xbb,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9181` to `:9191`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `BPF_ATOMIC`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9181`, "BPF_ATOMIC | BPF_W, BPF_OR | BPF_FETCH: Test: 0x12 | 0xab =
///   0xbb" (`{ { 0, 187 } }`): the kernel and uBPF load it.
/// - `:9182`, "BPF_ATOMIC | BPF_W, BPF_OR | BPF_FETCH: Test side effects, r10:
///   0x12 | 0xab = 0xbb" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9183`, "BPF_ATOMIC | BPF_W, BPF_OR | BPF_FETCH: Test side effects, r0:
///   0x12 | 0xab = 0xbb" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9184`, "BPF_ATOMIC | BPF_W, BPF_OR | BPF_FETCH: Test fetch: 0x12 | 0xab
///   = 0xbb" (`{ { 0, 18 } }`): the kernel and uBPF load it.
/// - `:9186`, "BPF_ATOMIC | BPF_DW, BPF_OR: Test: 0x12 | 0xab = 0xbb" (`{ { 0,
///   187 } }`): the kernel and uBPF load it.
/// - `:9188`, "BPF_ATOMIC | BPF_DW, BPF_OR: Test side effects, r0: 0x12 | 0xab
///   = 0xbb" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9189`, "BPF_ATOMIC | BPF_DW, BPF_OR: Test fetch: 0x12 | 0xab = 0xbb" (`{
///   { 0, 171 } }`): the kernel and uBPF load it.
/// - `:9191`, "BPF_ATOMIC | BPF_DW, BPF_OR | BPF_FETCH: Test: 0x12 | 0xab =
///   0xbb" (`{ { 0, 187 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r5: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r5 = u64::from(slot.fetch_or(low32(r5), SeqCst));
        let r0 = u64::from(slot.load(Relaxed));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r0 = u64::from(slot.fetch_or(low32(r0), SeqCst));
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r1 = u64::from(slot.fetch_or(low32(r1), SeqCst));
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_fetch_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let r3 = u64::from(slot.fetch_or(low32(r3), SeqCst));
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_or_test_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r5: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_or(r5, Relaxed);
        let r0 = slot.load(Relaxed);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_or_test_side_effects_r0_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_or(r1, Relaxed);
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_or_test_fetch_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_or(r3, Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r5: u64 = 171;
        slot.store(18, Relaxed);
        let _r5 = slot.fetch_or(r5, SeqCst);
        let r0 = slot.load(Relaxed);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(
        bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_0x12_0xab_0xbb,
        bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_fetch_0x12_0xab_0xbb,
        bpf_atomic_bpf_dw_bpf_or_test_0x12_0xab_0xbb,
        bpf_atomic_bpf_dw_bpf_or_test_fetch_0x12_0xab_0xbb,
        bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_0x12_0xab_0xbb,
        => [EBPF, LinuxSafe, XDP]
    );
    pending!(
        bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbb,
        bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbb,
        bpf_atomic_bpf_dw_bpf_or_test_side_effects_r0_0x12_0xab_0xbb,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9193` to `:9202`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `BPF_ATOMIC`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9193`, "BPF_ATOMIC | BPF_DW, BPF_OR | BPF_FETCH: Test side effects, r0:
///   0x12 | 0xab = 0xbb" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9194`, "BPF_ATOMIC | BPF_DW, BPF_OR | BPF_FETCH: Test fetch: 0x12 | 0xab
///   = 0xbb" (`{ { 0, 18 } }`): the kernel and uBPF load it.
/// - `:9196`, "BPF_ATOMIC | BPF_W, BPF_XOR: Test: 0x12 ^ 0xab = 0xb9" (`{ { 0,
///   185 } }`): the kernel and uBPF load it.
/// - `:9197`, "BPF_ATOMIC | BPF_W, BPF_XOR: Test side effects, r10: 0x12 ^ 0xab
///   = 0xb9" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9198`, "BPF_ATOMIC | BPF_W, BPF_XOR: Test side effects, r0: 0x12 ^ 0xab
///   = 0xb9" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9199`, "BPF_ATOMIC | BPF_W, BPF_XOR: Test fetch: 0x12 ^ 0xab = 0xb9" (`{
///   { 0, 171 } }`): the kernel and uBPF load it.
/// - `:9201`, "BPF_ATOMIC | BPF_W, BPF_XOR | BPF_FETCH: Test: 0x12 ^ 0xab =
///   0xb9" (`{ { 0, 185 } }`): the kernel and uBPF load it.
/// - `:9202`, "BPF_ATOMIC | BPF_W, BPF_XOR | BPF_FETCH: Test side effects, r10:
///   0x12 ^ 0xab = 0xb9" (`{ { 0, 0 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 171;
        slot.store(18, Relaxed);
        let _r1 = slot.fetch_or(r1, SeqCst);
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_fetch_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        let r3 = slot.fetch_or(r3, SeqCst);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xor_test_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r5: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_xor(low32(r5), Relaxed);
        let r0 = u64::from(slot.load(Relaxed));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xor_test_side_effects_r10_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_xor(low32(r0), Relaxed);
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xor_test_side_effects_r0_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_xor(low32(r1), Relaxed);
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xor_test_fetch_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_xor(low32(r3), Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r5: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r5 = u64::from(slot.fetch_xor(low32(r5), SeqCst));
        let r0 = u64::from(slot.load(Relaxed));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_side_effects_r10_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r0 = u64::from(slot.fetch_xor(low32(r0), SeqCst));
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(
        bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_fetch_0x12_0xab_0xbb,
        bpf_atomic_bpf_w_bpf_xor_test_0x12_0xab_0xb9,
        bpf_atomic_bpf_w_bpf_xor_test_fetch_0x12_0xab_0xb9,
        bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_0x12_0xab_0xb9,
        => [EBPF, LinuxSafe, XDP]
    );
    pending!(
        bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbb,
        bpf_atomic_bpf_w_bpf_xor_test_side_effects_r10_0x12_0xab_0xb9,
        bpf_atomic_bpf_w_bpf_xor_test_side_effects_r0_0x12_0xab_0xb9,
        bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_side_effects_r10_0x12_0xab_0xb9,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9203` to `:9214`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `BPF_ATOMIC`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9203`, "BPF_ATOMIC | BPF_W, BPF_XOR | BPF_FETCH: Test side effects, r0:
///   0x12 ^ 0xab = 0xb9" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9204`, "BPF_ATOMIC | BPF_W, BPF_XOR | BPF_FETCH: Test fetch: 0x12 ^ 0xab
///   = 0xb9" (`{ { 0, 18 } }`): the kernel and uBPF load it.
/// - `:9206`, "BPF_ATOMIC | BPF_DW, BPF_XOR: Test: 0x12 ^ 0xab = 0xb9" (`{ { 0,
///   185 } }`): the kernel and uBPF load it.
/// - `:9208`, "BPF_ATOMIC | BPF_DW, BPF_XOR: Test side effects, r0: 0x12 ^ 0xab
///   = 0xb9" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9209`, "BPF_ATOMIC | BPF_DW, BPF_XOR: Test fetch: 0x12 ^ 0xab = 0xb9"
///   (`{ { 0, 171 } }`): the kernel and uBPF load it.
/// - `:9211`, "BPF_ATOMIC | BPF_DW, BPF_XOR | BPF_FETCH: Test: 0x12 ^ 0xab =
///   0xb9" (`{ { 0, 185 } }`): the kernel and uBPF load it.
/// - `:9213`, "BPF_ATOMIC | BPF_DW, BPF_XOR | BPF_FETCH: Test side effects, r0:
///   0x12 ^ 0xab = 0xb9" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9214`, "BPF_ATOMIC | BPF_DW, BPF_XOR | BPF_FETCH: Test fetch: 0x12 ^
///   0xab = 0xb9" (`{ { 0, 18 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_side_effects_r0_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r1 = u64::from(slot.fetch_xor(low32(r1), SeqCst));
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_fetch_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let r3 = u64::from(slot.fetch_xor(low32(r3), SeqCst));
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xor_test_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r5: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_xor(r5, Relaxed);
        let r0 = slot.load(Relaxed);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xor_test_side_effects_r0_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_xor(r1, Relaxed);
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xor_test_fetch_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_xor(r3, Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r5: u64 = 171;
        slot.store(18, Relaxed);
        let _r5 = slot.fetch_xor(r5, SeqCst);
        let r0 = slot.load(Relaxed);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_side_effects_r0_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 171;
        slot.store(18, Relaxed);
        let _r1 = slot.fetch_xor(r1, SeqCst);
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_fetch_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        let r3 = slot.fetch_xor(r3, SeqCst);
        let r0 = u64::from(low32(r3));
        r0
    }

    holds!(
        bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_fetch_0x12_0xab_0xb9,
        bpf_atomic_bpf_dw_bpf_xor_test_0x12_0xab_0xb9,
        bpf_atomic_bpf_dw_bpf_xor_test_fetch_0x12_0xab_0xb9,
        bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_0x12_0xab_0xb9,
        bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_fetch_0x12_0xab_0xb9,
        => [EBPF, LinuxSafe, XDP]
    );
    pending!(
        bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_side_effects_r0_0x12_0xab_0xb9,
        bpf_atomic_bpf_dw_bpf_xor_test_side_effects_r0_0x12_0xab_0xb9,
        bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_side_effects_r0_0x12_0xab_0xb9,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9216` to `:9232`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `BPF_ATOMIC`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9216`, "BPF_ATOMIC | BPF_W, BPF_XCHG: Test: 0x12 xchg 0xab = 0xab" (`{ {
///   0, 171 } }`): the kernel and uBPF load it.
/// - `:9217`, "BPF_ATOMIC | BPF_W, BPF_XCHG: Test side effects, r10: 0x12 xchg
///   0xab = 0xab" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9218`, "BPF_ATOMIC | BPF_W, BPF_XCHG: Test side effects, r0: 0x12 xchg
///   0xab = 0xab" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9219`, "BPF_ATOMIC | BPF_W, BPF_XCHG: Test fetch: 0x12 xchg 0xab = 0xab"
///   (`{ { 0, 18 } }`): the kernel and uBPF load it.
/// - `:9221`, "BPF_ATOMIC | BPF_DW, BPF_XCHG: Test: 0x12 xchg 0xab = 0xab" (`{
///   { 0, 171 } }`): the kernel and uBPF load it.
/// - `:9223`, "BPF_ATOMIC | BPF_DW, BPF_XCHG: Test side effects, r0: 0x12 xchg
///   0xab = 0xab" (`{ { 0, 0 } }`): the kernel and uBPF load it.
/// - `:9224`, "BPF_ATOMIC | BPF_DW, BPF_XCHG: Test fetch: 0x12 xchg 0xab =
///   0xab" (`{ { 0, 18 } }`): the kernel and uBPF load it.
/// - `:9232`, "BPF_ATOMIC | BPF_W, BPF_CMPXCHG: Test successful return" (`{ {
///   0, 0x1234567 } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xchg_test_0x12_xchg_0xab_0xab(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r5: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r5 = u64::from(slot.swap(low32(r5), SeqCst));
        let r0 = u64::from(slot.load(Relaxed));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xchg_test_side_effects_r10_0x12_xchg_0xab_0xab(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r0 = u64::from(slot.swap(low32(r0), SeqCst));
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xchg_test_side_effects_r0_0x12_xchg_0xab_0xab(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let _r1 = u64::from(slot.swap(low32(r1), SeqCst));
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xchg_test_fetch_0x12_xchg_0xab_0xab(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let r3 = u64::from(slot.swap(low32(r3), SeqCst));
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xchg_test_0x12_xchg_0xab_0xab(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r5: u64 = 171;
        slot.store(18, Relaxed);
        let _r5 = slot.swap(r5, SeqCst);
        let r0 = slot.load(Relaxed);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xchg_test_side_effects_r0_0x12_xchg_0xab_0xab(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r10 = (&raw const slot).cast::<u8>().wrapping_add(40);
        let r0 = r10;
        let r1: u64 = 171;
        slot.store(18, Relaxed);
        let _r1 = slot.swap(r1, SeqCst);
        let r0 = address(r0).wrapping_sub(address(r10));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xchg_test_fetch_0x12_xchg_0xab_0xab(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        let r3 = slot.swap(r3, SeqCst);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_cmpxchg_test_successful_return(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        slot.store(0x1234567, Relaxed);
        let r0 = u64::from(0x1234567_u32);
        let r3 = u64::from(0x89abcdef_u32);
        let r0 = u64::from(
            slot.compare_exchange(low32(r0), low32(r3), SeqCst, SeqCst)
                .unwrap_or_else(core::convert::identity),
        );
        r0
    }

    holds!(
        bpf_atomic_bpf_w_bpf_xchg_test_0x12_xchg_0xab_0xab,
        bpf_atomic_bpf_w_bpf_xchg_test_fetch_0x12_xchg_0xab_0xab,
        bpf_atomic_bpf_dw_bpf_xchg_test_0x12_xchg_0xab_0xab,
        bpf_atomic_bpf_dw_bpf_xchg_test_fetch_0x12_xchg_0xab_0xab,
        bpf_atomic_bpf_w_bpf_cmpxchg_test_successful_return,
        => [EBPF, LinuxSafe, XDP]
    );
    pending!(
        bpf_atomic_bpf_w_bpf_xchg_test_side_effects_r10_0x12_xchg_0xab_0xab,
        bpf_atomic_bpf_w_bpf_xchg_test_side_effects_r0_0x12_xchg_0xab_0xab,
        bpf_atomic_bpf_dw_bpf_xchg_test_side_effects_r0_0x12_xchg_0xab_0xab,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9246` to `:9360`, the `INTERNAL` programs of `tests[]` whose
/// description opens with `BPF_ATOMIC`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9246`, "BPF_ATOMIC | BPF_W, BPF_CMPXCHG: Test successful store" (`{ { 0,
///   0x89abcdef } }`): the kernel and uBPF load it.
/// - `:9261`, "BPF_ATOMIC | BPF_W, BPF_CMPXCHG: Test failure return" (`{ { 0,
///   0x1234567 } }`): the kernel and uBPF load it.
/// - `:9275`, "BPF_ATOMIC | BPF_W, BPF_CMPXCHG: Test failure store" (`{ { 0,
///   0x1234567 } }`): the kernel and uBPF load it.
/// - `:9290`, "BPF_ATOMIC | BPF_W, BPF_CMPXCHG: Test side effects" (`{ { 0,
///   0x89abcdef } }`): the kernel and uBPF load it.
/// - `:9307`, "BPF_ATOMIC | BPF_DW, BPF_CMPXCHG: Test successful return" (`{ {
///   0, 0 } }`): the kernel and uBPF load it.
/// - `:9324`, "BPF_ATOMIC | BPF_DW, BPF_CMPXCHG: Test successful store" (`{ {
///   0, 0 } }`): the kernel and uBPF load it.
/// - `:9342`, "BPF_ATOMIC | BPF_DW, BPF_CMPXCHG: Test failure return" (`{ { 0,
///   0 } }`): the kernel and uBPF load it.
/// - `:9360`, "BPF_ATOMIC | BPF_DW, BPF_CMPXCHG: Test failure store" (`{ { 0, 0
///   } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_cmpxchg_test_successful_store(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        slot.store(0x1234567, Relaxed);
        let r0 = u64::from(0x1234567_u32);
        let r3 = u64::from(0x89abcdef_u32);
        let _r0 = u64::from(
            slot.compare_exchange(low32(r0), low32(r3), SeqCst, SeqCst)
                .unwrap_or_else(core::convert::identity),
        );
        let r0 = u64::from(slot.load(Relaxed));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_cmpxchg_test_failure_return(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        slot.store(0x1234567, Relaxed);
        let r0 = u64::from(0x76543210_u32);
        let r3 = u64::from(0x89abcdef_u32);
        let r0 = u64::from(
            slot.compare_exchange(low32(r0), low32(r3), SeqCst, SeqCst)
                .unwrap_or_else(core::convert::identity),
        );
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_cmpxchg_test_failure_store(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        slot.store(0x1234567, Relaxed);
        let r0 = u64::from(0x76543210_u32);
        let r3 = u64::from(0x89abcdef_u32);
        let _r0 = u64::from(
            slot.compare_exchange(low32(r0), low32(r3), SeqCst, SeqCst)
                .unwrap_or_else(core::convert::identity),
        );
        let r0 = u64::from(slot.load(Relaxed));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_cmpxchg_test_side_effects(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        slot.store(0x1234567, Relaxed);
        let r0 = u64::from(0x1234567_u32);
        let r3 = u64::from(0x89abcdef_u32);
        let r0 = u64::from(
            slot.compare_exchange(low32(r0), low32(r3), SeqCst, SeqCst)
                .unwrap_or_else(core::convert::identity),
        );
        let _r0 = u64::from(
            slot.compare_exchange(low32(r0), low32(r3), SeqCst, SeqCst)
                .unwrap_or_else(core::convert::identity),
        );
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_cmpxchg_test_successful_return(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r1: u64 = 0x123456789abcdef;
        let r2: u64 = 0xfedcba9876543210;
        let mut r0 = r1;
        slot.store(r1, Relaxed);
        r0 = slot
            .compare_exchange(r0, r2, SeqCst, SeqCst)
            .unwrap_or_else(core::convert::identity);
        'insn9: {
            if r0 != r1 {
                break 'insn9;
            }
            r0 = r0.wrapping_sub(r1);
        }
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_cmpxchg_test_successful_store(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r1: u64 = 0x123456789abcdef;
        let r2: u64 = 0xfedcba9876543210;
        let mut r0 = r1;
        slot.store(r0, Relaxed);
        let _r0 = slot
            .compare_exchange(r0, r2, SeqCst, SeqCst)
            .unwrap_or_else(core::convert::identity);
        r0 = slot.load(Relaxed);
        'insn10: {
            if r0 != r2 {
                break 'insn10;
            }
            r0 = r0.wrapping_sub(r2);
        }
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_cmpxchg_test_failure_return(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r1: u64 = 0x123456789abcdef;
        let r2: u64 = 0xfedcba9876543210;
        let mut r0 = r1;
        r0 = r0.wrapping_add(1);
        slot.store(r1, Relaxed);
        r0 = slot
            .compare_exchange(r0, r2, SeqCst, SeqCst)
            .unwrap_or_else(core::convert::identity);
        'insn10: {
            if r0 != r1 {
                break 'insn10;
            }
            r0 = r0.wrapping_sub(r1);
        }
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_cmpxchg_test_failure_store(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r1: u64 = 0x123456789abcdef;
        let r2: u64 = 0xfedcba9876543210;
        let mut r0 = r1;
        r0 = r0.wrapping_add(1);
        slot.store(r1, Relaxed);
        let _r0 = slot
            .compare_exchange(r0, r2, SeqCst, SeqCst)
            .unwrap_or_else(core::convert::identity);
        r0 = slot.load(Relaxed);
        'insn11: {
            if r0 != r1 {
                break 'insn11;
            }
            r0 = r0.wrapping_sub(r1);
        }
        r0
    }

    holds!(
        bpf_atomic_bpf_w_bpf_cmpxchg_test_successful_store,
        bpf_atomic_bpf_w_bpf_cmpxchg_test_failure_return,
        bpf_atomic_bpf_w_bpf_cmpxchg_test_failure_store,
        bpf_atomic_bpf_w_bpf_cmpxchg_test_side_effects,
        bpf_atomic_bpf_dw_bpf_cmpxchg_test_successful_return,
        bpf_atomic_bpf_dw_bpf_cmpxchg_test_successful_store,
        bpf_atomic_bpf_dw_bpf_cmpxchg_test_failure_return,
        bpf_atomic_bpf_dw_bpf_cmpxchg_test_failure_store,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9379`, the `INTERNAL` program of `tests[]` whose description
/// opens with `BPF_ATOMIC`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:9379`, "BPF_ATOMIC | BPF_DW, BPF_CMPXCHG: Test side effects" (`{ { 0, 0
///   } }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_cmpxchg_test_side_effects(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r1: u64 = 0x123456789abcdef;
        let r2: u64 = 0xfedcba9876543210;
        let mut r0 = r1;
        slot.store(r1, Relaxed);
        let _r0 = slot
            .compare_exchange(r0, r2, SeqCst, SeqCst)
            .unwrap_or_else(core::convert::identity);
        r0 = 0xfedcba9876543210;
        'insn11: {
            if r0 != r2 {
                break 'insn11;
            }
            r0 = r0.wrapping_sub(r2);
        }
        r0
    }

    holds!(bpf_atomic_bpf_dw_bpf_cmpxchg_test_side_effects => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12192` to `:12199`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `Atomic_BPF_DW`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12192`, "Atomic_BPF_DW BPF_ADD: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12193`, "Atomic_BPF_DW BPF_AND: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12194`, "Atomic_BPF_DW BPF_OR: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12195`, "Atomic_BPF_DW BPF_XOR: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12196`, "Atomic_BPF_DW BPF_ADD | BPF_FETCH: no clobbering" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:12197`, "Atomic_BPF_DW BPF_AND | BPF_FETCH: no clobbering" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:12198`, "Atomic_BPF_DW BPF_OR | BPF_FETCH: no clobbering" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:12199`, "Atomic_BPF_DW BPF_XOR | BPF_FETCH: no clobbering" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn atomic_bpf_dw_bpf_add_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(0, Relaxed);
        slot.fetch_add(r1, Relaxed);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_dw_bpf_and_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(0, Relaxed);
        slot.fetch_and(r1, Relaxed);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_dw_bpf_or_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(0, Relaxed);
        slot.fetch_or(r1, Relaxed);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_dw_bpf_xor_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(0, Relaxed);
        slot.fetch_xor(r1, Relaxed);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_dw_bpf_add_bpf_fetch_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(1, Relaxed);
        let r1 = slot.fetch_add(r1, SeqCst);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_dw_bpf_and_bpf_fetch_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(1, Relaxed);
        let r1 = slot.fetch_and(r1, SeqCst);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_dw_bpf_or_bpf_fetch_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(1, Relaxed);
        let r1 = slot.fetch_or(r1, SeqCst);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_dw_bpf_xor_bpf_fetch_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(1, Relaxed);
        let r1 = slot.fetch_xor(r1, SeqCst);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        atomic_bpf_dw_bpf_add_no_clobbering,
        atomic_bpf_dw_bpf_and_no_clobbering,
        atomic_bpf_dw_bpf_or_no_clobbering,
        atomic_bpf_dw_bpf_xor_no_clobbering,
        atomic_bpf_dw_bpf_add_bpf_fetch_no_clobbering,
        atomic_bpf_dw_bpf_and_bpf_fetch_no_clobbering,
        atomic_bpf_dw_bpf_or_bpf_fetch_no_clobbering,
        atomic_bpf_dw_bpf_xor_bpf_fetch_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12200` to `:12201`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `Atomic_BPF_DW`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12200`, "Atomic_BPF_DW BPF_XCHG: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12201`, "Atomic_BPF_DW BPF_CMPXCHG: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn atomic_bpf_dw_bpf_xchg_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(1, Relaxed);
        let r1 = slot.swap(r1, SeqCst);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_dw_bpf_cmpxchg_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(0, Relaxed);
        r0 = slot
            .compare_exchange(r0, r1, SeqCst, SeqCst)
            .unwrap_or_else(core::convert::identity);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        atomic_bpf_dw_bpf_xchg_no_clobbering,
        atomic_bpf_dw_bpf_cmpxchg_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12203` to `:12210`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `Atomic_BPF_W`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12203`, "Atomic_BPF_W BPF_ADD: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12204`, "Atomic_BPF_W BPF_AND: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12205`, "Atomic_BPF_W BPF_OR: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12206`, "Atomic_BPF_W BPF_XOR: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12207`, "Atomic_BPF_W BPF_ADD | BPF_FETCH: no clobbering" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:12208`, "Atomic_BPF_W BPF_AND | BPF_FETCH: no clobbering" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:12209`, "Atomic_BPF_W BPF_OR | BPF_FETCH: no clobbering" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
/// - `:12210`, "Atomic_BPF_W BPF_XOR | BPF_FETCH: no clobbering" (`{ { 0, 1 }
///   }`): the kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn atomic_bpf_w_bpf_add_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(0, Relaxed);
        slot.fetch_add(low32(r1), Relaxed);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_w_bpf_and_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(0, Relaxed);
        slot.fetch_and(low32(r1), Relaxed);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_w_bpf_or_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(0, Relaxed);
        slot.fetch_or(low32(r1), Relaxed);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_w_bpf_xor_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(0, Relaxed);
        slot.fetch_xor(low32(r1), Relaxed);
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_w_bpf_add_bpf_fetch_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(1, Relaxed);
        let r1 = u64::from(slot.fetch_add(low32(r1), SeqCst));
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_w_bpf_and_bpf_fetch_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(1, Relaxed);
        let r1 = u64::from(slot.fetch_and(low32(r1), SeqCst));
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_w_bpf_or_bpf_fetch_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(1, Relaxed);
        let r1 = u64::from(slot.fetch_or(low32(r1), SeqCst));
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_w_bpf_xor_bpf_fetch_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(1, Relaxed);
        let r1 = u64::from(slot.fetch_xor(low32(r1), SeqCst));
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        atomic_bpf_w_bpf_add_no_clobbering,
        atomic_bpf_w_bpf_and_no_clobbering,
        atomic_bpf_w_bpf_or_no_clobbering,
        atomic_bpf_w_bpf_xor_no_clobbering,
        atomic_bpf_w_bpf_add_bpf_fetch_no_clobbering,
        atomic_bpf_w_bpf_and_bpf_fetch_no_clobbering,
        atomic_bpf_w_bpf_or_bpf_fetch_no_clobbering,
        atomic_bpf_w_bpf_xor_bpf_fetch_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12211` to `:12212`, the `INTERNAL` programs of `tests[]`
/// whose description opens with `Atomic_BPF_W`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12211`, "Atomic_BPF_W BPF_XCHG: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
/// - `:12212`, "Atomic_BPF_W BPF_CMPXCHG: no clobbering" (`{ { 0, 1 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn atomic_bpf_w_bpf_xchg_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(1, Relaxed);
        let r1 = u64::from(slot.swap(low32(r1), SeqCst));
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    #[inline(never)]
    fn atomic_bpf_w_bpf_cmpxchg_no_clobbering(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let mut r0: u64 = 0;
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        let r6: u64 = 6;
        let r7: u64 = 7;
        let r8: u64 = 8;
        let r9: u64 = 9;
        slot.store(0, Relaxed);
        r0 = u64::from(
            slot.compare_exchange(low32(r0), low32(r1), SeqCst, SeqCst)
                .unwrap_or_else(core::convert::identity),
        );
        'insn23: {
            if r0 != 0 {
                break 'insn23;
            }
            if r1 != 1 {
                break 'insn23;
            }
            if r2 != 2 {
                break 'insn23;
            }
            if r3 != 3 {
                break 'insn23;
            }
            if r4 != 4 {
                break 'insn23;
            }
            if r5 != 5 {
                break 'insn23;
            }
            if r6 != 6 {
                break 'insn23;
            }
            if r7 != 7 {
                break 'insn23;
            }
            if r8 != 8 {
                break 'insn23;
            }
            if r9 != 9 {
                break 'insn23;
            }
            r0 = 1;
        }
        r0
    }

    holds!(
        atomic_bpf_w_bpf_xchg_no_clobbering,
        atomic_bpf_w_bpf_cmpxchg_no_clobbering,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:12263`, the `INTERNAL` program of `tests[]` whose
/// description opens with `ATOMIC_W_ADD`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12263`, "ATOMIC_W_ADD: src preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn atomic_w_add_src_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        slot.store(0, Relaxed);
        slot.fetch_add(low32(r1), Relaxed);
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(atomic_w_add_src_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12264`, the `INTERNAL` program of `tests[]` whose
/// description opens with `ATOMIC_W_AND`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12264`, "ATOMIC_W_AND: src preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn atomic_w_and_src_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        slot.store(0, Relaxed);
        slot.fetch_and(low32(r1), Relaxed);
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(atomic_w_and_src_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12265`, the `INTERNAL` program of `tests[]` whose
/// description opens with `ATOMIC_W_OR`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12265`, "ATOMIC_W_OR: src preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn atomic_w_or_src_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        slot.store(0, Relaxed);
        slot.fetch_or(low32(r1), Relaxed);
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(atomic_w_or_src_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12266`, the `INTERNAL` program of `tests[]` whose
/// description opens with `ATOMIC_W_XOR`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12266`, "ATOMIC_W_XOR: src preserved in zext" (`{ { 0, 0 } }`): the
///   kernel and uBPF load it.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn atomic_w_xor_src_preserved_in_zext(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r0: u64 = 0x123456789acbdef;
        let r1 = r0;
        slot.store(0, Relaxed);
        slot.fetch_xor(low32(r1), Relaxed);
        let r0 = r0.wrapping_sub(r1);
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    holds!(atomic_w_xor_src_preserved_in_zext => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:12270`, the `INTERNAL` program of `tests[]` whose
/// description opens with `ATOMIC_W_CMPXCHG`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled:
///
/// - `:12270`, "ATOMIC_W_CMPXCHG: src preserved in zext" (`{ { 0, 0 } }`): the
///   kernel ends `atomic_w_cmpxchg_src_preserved_in_zext_kernel` at instruction
///   3 (`R0 !read_ok`) and uBPF loads `atomic_w_cmpxchg_src_preserved_in_zext`,
///   which takes `r0`, the register the program reads unwritten.
///
/// Each body carries the verdict `bpf_check` gives the instructions as a socket
/// filter of the privileged loader and the verdict of uBPF `validate`.
const _: () = {
    #[inline(never)]
    fn atomic_w_cmpxchg_src_preserved_in_zext(r0: u64) -> u64 {
        let slot = AtomicU32::new(0);
        let r1: u64 = 0x123456789acbdef;
        let r2 = r1;
        let r0 = core::convert::identity(r0);
        slot.store(0, Relaxed);
        let _r0 = u64::from(
            slot.compare_exchange(low32(r0), low32(r1), SeqCst, SeqCst)
                .unwrap_or_else(core::convert::identity),
        );
        let r1 = r1.wrapping_sub(r2);
        let r2 = r1;
        let r2 = r2 >> 32;
        let r1 = r1 | r2;
        let r0 = r1;
        r0
    }

    #[inline(never)]
    fn atomic_w_cmpxchg_src_preserved_in_zext_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let r1: u64 = 0x123456789acbdef;
        let _r2 = r1;
        ended()
    }

    holds!(atomic_w_cmpxchg_src_preserved_in_zext => [EBPF]);
    breaks!(atomic_w_cmpxchg_src_preserved_in_zext_kernel => [LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:9147` to `:9222`, the 64-bit programs of
/// `BPF_ATOMIC_OP_TEST2` in `tests[]`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled: `r1 = r10`, the
/// update 0xab in `r0`, the 4-byte store of 0x12 at `r10 - 40`, the 8-byte
/// atomic on `r10 - 40` with `r0`, then `r0 = r10; r0 -= r1` and the fold of
/// the high half into the low half, so the program returns 0 where the
/// atomic leaves `r10` in place:
///
/// - `:9147`, "BPF_ATOMIC | BPF_DW, BPF_ADD: Test side effects, r10: 0x12 +
///   0xab = 0xbd" (`{ { 0, 0 } }`).
/// - `:9152`, "BPF_ATOMIC | BPF_DW, BPF_ADD | BPF_FETCH: Test side effects,
///   r10: 0x12 + 0xab = 0xbd" (`{ { 0, 0 } }`).
/// - `:9167`, "BPF_ATOMIC | BPF_DW, BPF_AND: Test side effects, r10: 0x12 &
///   0xab = 0x02" (`{ { 0, 0 } }`).
/// - `:9172`, "BPF_ATOMIC | BPF_DW, BPF_AND | BPF_FETCH: Test side effects,
///   r10: 0x12 & 0xab = 0x02" (`{ { 0, 0 } }`).
/// - `:9187`, "BPF_ATOMIC | BPF_DW, BPF_OR: Test side effects, r10: 0x12 | 0xab
///   = 0xbb" (`{ { 0, 0 } }`).
/// - `:9192`, "BPF_ATOMIC | BPF_DW, BPF_OR | BPF_FETCH: Test side effects, r10:
///   0x12 | 0xab = 0xbb" (`{ { 0, 0 } }`).
/// - `:9207`, "BPF_ATOMIC | BPF_DW, BPF_XOR: Test side effects, r10: 0x12 ^
///   0xab = 0xb9" (`{ { 0, 0 } }`).
/// - `:9212`, "BPF_ATOMIC | BPF_DW, BPF_XOR | BPF_FETCH: Test side effects,
///   r10: 0x12 ^ 0xab = 0xb9" (`{ { 0, 0 } }`).
/// - `:9222`, "BPF_ATOMIC | BPF_DW, BPF_XCHG: Test side effects, r10: 0x12 xchg
///   0xab = 0xab" (`{ { 0, 0 } }`).
///
/// The 4-byte store leaves the high half of the 8-byte slot unwritten, which
/// the atomic reads: the frame reads as the 40 bytes of `MaybeUninit<[u64;
/// 5]>`, the store as `store32` and the atomic as `from_ptr` on the slot,
/// `slot` of the width of the atomic. `bpf_check` admits the read of the
/// unwritten half for the privileged loader (`allow_uninit_stack`) and the
/// difference of two frame pointers (`allow_ptr_leaks`), and uBPF
/// `validate` admits the same instructions: the kernel and uBPF load the
/// nine programs.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_add_test_side_effects_r10_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -40, 0x12);
        // SAFETY: the 8-byte atomic addresses the frame slot at `r10 - 40`,
        // the first 8 bytes of the frame, aligned to 8.
        let slot = unsafe {
            AtomicU64::from_ptr(r10.wrapping_offset(-40).cast::<u64>())
        };
        slot.fetch_add(r0, Relaxed);
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbd(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -40, 0x12);
        // SAFETY: the 8-byte atomic addresses the frame slot at `r10 - 40`,
        // the first 8 bytes of the frame, aligned to 8.
        let slot = unsafe {
            AtomicU64::from_ptr(r10.wrapping_offset(-40).cast::<u64>())
        };
        let _r0 = slot.fetch_add(r0, SeqCst);
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_and_test_side_effects_r10_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -40, 0x12);
        // SAFETY: the 8-byte atomic addresses the frame slot at `r10 - 40`,
        // the first 8 bytes of the frame, aligned to 8.
        let slot = unsafe {
            AtomicU64::from_ptr(r10.wrapping_offset(-40).cast::<u64>())
        };
        slot.fetch_and(r0, Relaxed);
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_side_effects_r10_0x12_0xab_0x02(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -40, 0x12);
        // SAFETY: the 8-byte atomic addresses the frame slot at `r10 - 40`,
        // the first 8 bytes of the frame, aligned to 8.
        let slot = unsafe {
            AtomicU64::from_ptr(r10.wrapping_offset(-40).cast::<u64>())
        };
        let _r0 = slot.fetch_and(r0, SeqCst);
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_or_test_side_effects_r10_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -40, 0x12);
        // SAFETY: the 8-byte atomic addresses the frame slot at `r10 - 40`,
        // the first 8 bytes of the frame, aligned to 8.
        let slot = unsafe {
            AtomicU64::from_ptr(r10.wrapping_offset(-40).cast::<u64>())
        };
        slot.fetch_or(r0, Relaxed);
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbb(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -40, 0x12);
        // SAFETY: the 8-byte atomic addresses the frame slot at `r10 - 40`,
        // the first 8 bytes of the frame, aligned to 8.
        let slot = unsafe {
            AtomicU64::from_ptr(r10.wrapping_offset(-40).cast::<u64>())
        };
        let _r0 = slot.fetch_or(r0, SeqCst);
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xor_test_side_effects_r10_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -40, 0x12);
        // SAFETY: the 8-byte atomic addresses the frame slot at `r10 - 40`,
        // the first 8 bytes of the frame, aligned to 8.
        let slot = unsafe {
            AtomicU64::from_ptr(r10.wrapping_offset(-40).cast::<u64>())
        };
        slot.fetch_xor(r0, Relaxed);
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_side_effects_r10_0x12_0xab_0xb9(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -40, 0x12);
        // SAFETY: the 8-byte atomic addresses the frame slot at `r10 - 40`,
        // the first 8 bytes of the frame, aligned to 8.
        let slot = unsafe {
            AtomicU64::from_ptr(r10.wrapping_offset(-40).cast::<u64>())
        };
        let _r0 = slot.fetch_xor(r0, SeqCst);
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xchg_test_side_effects_r10_0x12_xchg_0xab_0xab(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -40, 0x12);
        // SAFETY: the 8-byte atomic addresses the frame slot at `r10 - 40`,
        // the first 8 bytes of the frame, aligned to 8.
        let slot = unsafe {
            AtomicU64::from_ptr(r10.wrapping_offset(-40).cast::<u64>())
        };
        let _r0 = slot.swap(r0, SeqCst);
        let r0 = r10;
        let r0 = address(r0).wrapping_sub(address(r1));
        let r1 = r0;
        let r1 = r1 >> 32;
        let r0 = r0 | r1;
        r0
    }

    pending!(
        bpf_atomic_bpf_dw_bpf_add_test_side_effects_r10_0x12_0xab_0xbd,
        bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbd,
        bpf_atomic_bpf_dw_bpf_and_test_side_effects_r10_0x12_0xab_0x02,
        bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_side_effects_r10_0x12_0xab_0x02,
        bpf_atomic_bpf_dw_bpf_or_test_side_effects_r10_0x12_0xab_0xbb,
        bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbb,
        bpf_atomic_bpf_dw_bpf_xor_test_side_effects_r10_0x12_0xab_0xb9,
        bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_side_effects_r10_0x12_0xab_0xb9,
        bpf_atomic_bpf_dw_bpf_xchg_test_side_effects_r10_0x12_xchg_0xab_0xab,
        => [EBPF, LinuxSafe, XDP]
    );
};

/// `lib/test_bpf.c:9036` and `:9044`, the `INTERNAL` programs of `tests[]`
/// "STX_XADD_W: X + 1 + 1 + 1 + ..." and "STX_XADD_DW: X + 1 + 1 + 1 + ..."
/// (`{ { 0, 4134 } }`) that `bpf_fill_stxw` and `bpf_fill_stxdw` write
/// through `__bpf_fill_stxdw(self, size)`, which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled: `w0 = 1`, `*(size
/// *)(r10 - 40) = 42`, 4092 copies of `lock *(size *)(r10 - 40) += r0`, then
/// `r0 = *(size *)(r10 - 40); exit`, 4096 instructions.
///
/// `bpf_check` walks the additions on the frame slot for a socket filter of
/// the privileged loader, and uBPF `validate` admits the 4096 instructions:
/// the kernel and uBPF load both programs.
const _: () = {
    #[inline(never)]
    fn stx_xadd_w_x_1_1_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r0 = u64::from(1_u32);
        slot.store(42, Relaxed);
        // 4092 copies
        rept!([0 0 1 1 1 1 1 1 1 1 1 1]
            slot.fetch_add(low32(r0), Relaxed);
        );
        let r0 = u64::from(slot.load(Relaxed));
        r0
    }

    #[inline(never)]
    fn stx_xadd_dw_x_1_1_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU64::new(0);
        let r0 = u64::from(1_u32);
        slot.store(42, Relaxed);
        // 4092 copies
        rept!([0 0 1 1 1 1 1 1 1 1 1 1]
            slot.fetch_add(r0, Relaxed);
        );
        let r0 = slot.load(Relaxed);
        r0
    }

    holds!(stx_xadd_dw_x_1_1_1 => [EBPF, LinuxSafe, XDP]);
    pending!(stx_xadd_w_x_1_1_1 => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:13517` to `:13698`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_atomic64_<op>` and `bpf_fill_atomic32_<op>` write through
/// `__bpf_fill_atomic64(self, op)` and `__bpf_fill_atomic32(self, op)` (`{ {
/// 0, 1 } }`, `FLAG_NO_DATA`, `NR_PATTERN_RUNS`, `.stack_depth = 8`), which
/// `test_bpf` loads through `bpf_prog_select_runtime` with `bpf_check`
/// uncalled: `r0 = 0`, then for each operand pair of [`fill_pattern`] over 64
/// bits of each operand (blocks 0 and 5, 6300 pairs) the group of
/// `__bpf_emit_atomic64` (`__bpf_emit_atomic32`), `r0 = keep`, `r1 = dst`,
/// `r2 = src`, `r3 = res`, `r4 = fetch` and `r5 = keep`, each an `ld_imm64`
/// (`keep` the value `0x0123456789abcdef`, `res` the value of
/// `__bpf_alu_result` and `src` for `BPF_XCHG`, `fetch` the destination for
/// a fetching atomic and the source for the others, the low 32 bits of the
/// destination and of `res` for the 32-bit ones), the store of `r1` into the
/// frame slot `r10 - 8` (`r10 - 4`), the atomic of `r2` on it, the load of
/// the slot into `r1`, and `if r1 == r3`, `if r2 == r4` and `if r0 == r5`,
/// each `goto +1` over an `exit`; then `r0 = 1; exit`, 132303 instructions
/// each, the huge bodies of the block:
///
/// - `:13517` to `:13597`, "ATOMIC_DW_ADD: all operand magnitudes",
///   "ATOMIC_DW_AND", "ATOMIC_DW_OR", "ATOMIC_DW_XOR", "ATOMIC_DW_ADD_FETCH",
///   "ATOMIC_DW_AND_FETCH", "ATOMIC_DW_OR_FETCH", "ATOMIC_DW_XOR_FETCH" and
///   "ATOMIC_DW_XCHG".
/// - `:13618` to `:13698`, the same nine operations of "ATOMIC_W_ADD: all
///   operand magnitudes" to "ATOMIC_W_XCHG".
///
/// uBPF `validate` ends each program at its count (`too many instructions
/// (max 65536)`), and `bpf_check` walks the atomics on the frame slot for a
/// socket filter of the privileged loader, the loads of the slot unknown
/// scalars whose comparisons it walks on both sides, below the 1000000 of
/// `BPF_COMPLEXITY_LIMIT_INSNS`: uBPF ends each load and the kernel loads each
/// program, the kernel reading under the name plus `_kernel`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro atomic {
        (DW plain $slot:ident $method:ident $value:expr) => {{
            $slot.$method($value, Relaxed);
            $value
        }},
        (DW fetch $slot:ident $method:ident $value:expr) => {
            $slot.$method($value, SeqCst)
        },
        (W plain $slot:ident $method:ident $value:expr) => {{
            $slot.$method(low32($value), Relaxed);
            $value
        }},
        (W fetch $slot:ident $method:ident $value:expr) => {
            u64::from($slot.$method(low32($value), SeqCst))
        },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro fetched {
        (plain $dst:expr, $src:expr) => { $src },
        (fetch $dst:expr, $src:expr) => { $dst },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro magnitudes(
        $width:ident $atomic:ident $narrow:ident;
        $($line:literal $name:ident / $kernel:ident: $op:ident $fetch:ident $method:ident;)+
    ) {
        $(
            #[inline(never)]
            fn $name() -> u64 {
                ended()
            }

            #[inline(never)]
            fn $kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let _r0: u64 = 0;
                let slot = $atomic::new(0);
                fill_pattern!(64, 64, 0, 5, |dst, src| {
                    let narrow_dst = $narrow(dst.cast_unsigned());
                    let narrow_src = $narrow(src.cast_unsigned());
                    let res = alu_result(narrow_dst, narrow_src, $op, 0).unwrap_or(0);
                    let r0: u64 = 0x0123456789abcdef;
                    let r1 = narrow_dst;
                    let r2 = src.cast_unsigned();
                    let r3 = $narrow(res);
                    let r4 = fetched!($fetch narrow_dst, src.cast_unsigned());
                    let r5: u64 = 0x0123456789abcdef;
                    slot.store($narrow!(r1), Relaxed);
                    let r2 = atomic!($width $fetch slot $method r2);
                    let r1 = u64::from(slot.load(Relaxed));
                    if r1 != r3 {
                        return r0;
                    }
                    if r2 != r4 {
                        return r0;
                    }
                    if r0 != r5 {
                        return r0;
                    }
                });
                let r0: u64 = 1;
                r0
            }
        )+

        breaks!($($name),+ => [EBPF]);
        pending!($($kernel),+ => [LinuxSafe, XDP]);
    }

    /// The 64-bit operand of `__bpf_emit_atomic64`, kept whole.
    const fn whole(value: u64) -> u64 {
        value
    }

    /// The value a 64-bit store writes, the register itself.
    #[rustc_macro_transparency = "semiopaque"]
    macro whole($value:expr) {
        $value
    }

    /// The value a 32-bit store writes, the low 32 bits of the register.
    #[rustc_macro_transparency = "semiopaque"]
    macro zext32($value:expr) {
        low32($value)
    }

    magnitudes! {
        DW AtomicU64 whole;
        13517 atomic_dw_add_all_operand_magnitudes
            / atomic_dw_add_all_operand_magnitudes_kernel: BPF_ADD plain fetch_add;
        13527 atomic_dw_and_all_operand_magnitudes
            / atomic_dw_and_all_operand_magnitudes_kernel: BPF_AND plain fetch_and;
        13537 atomic_dw_or_all_operand_magnitudes
            / atomic_dw_or_all_operand_magnitudes_kernel: BPF_OR plain fetch_or;
        13547 atomic_dw_xor_all_operand_magnitudes
            / atomic_dw_xor_all_operand_magnitudes_kernel: BPF_XOR plain fetch_xor;
        13557 atomic_dw_add_fetch_all_operand_magnitudes
            / atomic_dw_add_fetch_all_operand_magnitudes_kernel: BPF_ADD fetch fetch_add;
        13567 atomic_dw_and_fetch_all_operand_magnitudes
            / atomic_dw_and_fetch_all_operand_magnitudes_kernel: BPF_AND fetch fetch_and;
        13577 atomic_dw_or_fetch_all_operand_magnitudes
            / atomic_dw_or_fetch_all_operand_magnitudes_kernel: BPF_OR fetch fetch_or;
        13587 atomic_dw_xor_fetch_all_operand_magnitudes
            / atomic_dw_xor_fetch_all_operand_magnitudes_kernel: BPF_XOR fetch fetch_xor;
        13597 atomic_dw_xchg_all_operand_magnitudes
            / atomic_dw_xchg_all_operand_magnitudes_kernel: BPF_MOV fetch swap;
    }

    magnitudes! {
        W AtomicU32 zext32;
        13618 atomic_w_add_all_operand_magnitudes
            / atomic_w_add_all_operand_magnitudes_kernel: BPF_ADD plain fetch_add;
        13628 atomic_w_and_all_operand_magnitudes
            / atomic_w_and_all_operand_magnitudes_kernel: BPF_AND plain fetch_and;
        13638 atomic_w_or_all_operand_magnitudes
            / atomic_w_or_all_operand_magnitudes_kernel: BPF_OR plain fetch_or;
        13648 atomic_w_xor_all_operand_magnitudes
            / atomic_w_xor_all_operand_magnitudes_kernel: BPF_XOR plain fetch_xor;
        13658 atomic_w_add_fetch_all_operand_magnitudes
            / atomic_w_add_fetch_all_operand_magnitudes_kernel: BPF_ADD fetch fetch_add;
        13668 atomic_w_and_fetch_all_operand_magnitudes
            / atomic_w_and_fetch_all_operand_magnitudes_kernel: BPF_AND fetch fetch_and;
        13678 atomic_w_or_fetch_all_operand_magnitudes
            / atomic_w_or_fetch_all_operand_magnitudes_kernel: BPF_OR fetch fetch_or;
        13688 atomic_w_xor_fetch_all_operand_magnitudes
            / atomic_w_xor_fetch_all_operand_magnitudes_kernel: BPF_XOR fetch fetch_xor;
        13698 atomic_w_xchg_all_operand_magnitudes
            / atomic_w_xchg_all_operand_magnitudes_kernel: BPF_MOV fetch swap;
    }
};

/// `lib/test_bpf.c:13607` and `:13708`, the `INTERNAL` programs of `tests[]`
/// "ATOMIC_DW_CMPXCHG: all operand magnitudes" and "ATOMIC_W_CMPXCHG: all
/// operand magnitudes" (`{ { 0, 1 } }`, `FLAG_NO_DATA`, `NR_PATTERN_RUNS`,
/// `.stack_depth = 8`) that `bpf_fill_cmpxchg64` and `bpf_fill_cmpxchg32`
/// write through `__bpf_fill_pattern` (blocks 0 and 5, 6300 pairs), which
/// `test_bpf` loads through `bpf_prog_select_runtime` with `bpf_check`
/// uncalled: `r0 = 0`, then for each pair the group of
/// `__bpf_emit_cmpxchg64`, `r0 = ~dst`, `r1 = dst` and `r2 = src`, the store
/// of `r1` into the frame slot, a compare-and-exchange that misses (`r0`
/// against `dst`), the load of the slot into `r3`, `if r1 == r3` and `if r0
/// == r3`, a compare-and-exchange that lands, the load into `r3`, `if r2 ==
/// r3` and `if r0 == r1`, each `goto +2` over `r0 = __LINE__; exit` (1821,
/// 1825, 1833 and 1837); then `r0 = 1; exit`, 144903 instructions, the huge
/// body of the block. The group of `__bpf_emit_cmpxchg32` places
/// `BPF_ZEXT_REG(R0)` (`w0 = w0` with `imm = 1`) past each 32-bit
/// compare-and-exchange, 170103 instructions.
///
/// uBPF `validate` ends both programs at their count (`too many instructions
/// (max 65536)`). `bpf_check` walks the 64-bit program on the frame slot for
/// a socket filter of the privileged loader, below the 1000000 of
/// `BPF_COMPLEXITY_LIMIT_INSNS`, and ends the 32-bit one at its first
/// `BPF_ZEXT_REG`, before it walks a path (`BPF_MOV uses reserved fields`,
/// `check_alu_fields`, `kernel/bpf/verifier.c:19075`), which uBPF ends too
/// (`Invalid immediate value 1 for opcode BC`): both checkers end the 32-bit
/// program, a body of the instructions before that `BPF_ZEXT_REG` and
/// [`ended`] in its place, and the kernel loads the 64-bit one, whose kernel
/// reading stands under the name plus `_kernel`.
const _: () = {
    #[inline(never)]
    fn atomic_dw_cmpxchg_all_operand_magnitudes() -> u64 {
        ended()
    }

    #[inline(never)]
    fn atomic_dw_cmpxchg_all_operand_magnitudes_kernel(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        let slot = AtomicU64::new(0);
        fill_pattern!(64, 64, 0, 5, |dst, src| {
            let r0 = !dst.cast_unsigned();
            let r1 = dst.cast_unsigned();
            let r2 = src.cast_unsigned();
            slot.store(r1, Relaxed);
            let r0 = slot
                .compare_exchange(r0, r2, SeqCst, SeqCst)
                .unwrap_or_else(identity);
            let r3 = slot.load(Relaxed);
            if r1 != r3 {
                return 1821;
            }
            if r0 != r3 {
                return 1825;
            }
            let r0 = slot
                .compare_exchange(r0, r2, SeqCst, SeqCst)
                .unwrap_or_else(identity);
            let r3 = slot.load(Relaxed);
            if r2 != r3 {
                return 1833;
            }
            if r0 != r1 {
                return 1837;
            }
        });
        let r0: u64 = 1;
        r0
    }

    #[inline(never)]
    fn atomic_w_cmpxchg_all_operand_magnitudes(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let _r0: u64 = 0;
        let slot = AtomicU32::new(0);
        let dst = pattern_value(0, -2, 1);
        let src = pattern_value(0, -2, 1);
        let r0 = !dst.cast_unsigned();
        let r1 = zext32(dst.cast_unsigned());
        let r2 = src.cast_unsigned();
        slot.store(low32(r1), Relaxed);
        let _r0 = slot
            .compare_exchange(low32(r0), low32(r2), SeqCst, SeqCst)
            .unwrap_or_else(identity);
        ended()
    }

    breaks!(atomic_dw_cmpxchg_all_operand_magnitudes => [EBPF]);
    pending!(atomic_dw_cmpxchg_all_operand_magnitudes_kernel => [LinuxSafe, XDP]);
    breaks!(atomic_w_cmpxchg_all_operand_magnitudes => [EBPF, LinuxSafe, XDP]);
};

/// `lib/test_bpf.c:13335` to `:13507`, the `INTERNAL` programs of `tests[]`
/// that `bpf_fill_atomic64_<op>_reg_pairs` and
/// `bpf_fill_atomic32_<op>_reg_pairs` write through
/// `__bpf_fill_atomic_reg_pairs(self, width, op)` (`{ { 0, 1 }
/// }`, `.stack_depth = 8`), which `test_bpf` loads through
/// `bpf_prog_select_runtime` with `bpf_check` uncalled. For each pair of `rd`
/// and `rs`, each of `R0` to `R9`, the group stores `mem` into the frame slot
/// `r10 - 8` through `r0`, sets `r0 = ~mem`, `rs = upd` and `rd = r10` in
/// that order, runs the atomic `lock *(width *)(rd - 8) <op>= rs`, then
/// compares `r0` with the value of memory or with `~mem` where `r0` names
/// neither register, `rs` with the value its operation leaves there, `rd`
/// with `r10` where the atomic leaves it in place, and the slot with the
/// value the operation writes, each with `w0 = __LINE__; exit` (2069, 2074,
/// 2093, 2098, 2106 and 2127) on a miss; where `rd` and `rs` name one
/// register the slot holds `mem <op> r10` (`r1 = mem; r1 <op>= r10`), `r10`
/// for `BPF_XCHG` and `mem` for `BPF_CMPXCHG`. `mem` and `upd` are
/// `0x0123456789abcdef` and `0xfedcba9876543210` (`0x01234567` and
/// `0x76543210` for the 32-bit ones); `BPF_ZEXT_REG(R0)` follows each 32-bit
/// compare-and-exchange; then `r0 = 1; exit`:
///
/// - `:13335` to `:13398`, "ATOMIC_DW_ADD: register combinations",
///   "ATOMIC_DW_AND", "ATOMIC_DW_OR" and "ATOMIC_DW_XOR" (3180 instructions),
///   "ATOMIC_DW_ADD_FETCH", "ATOMIC_DW_AND_FETCH", "ATOMIC_DW_OR_FETCH" and
///   "ATOMIC_DW_XOR_FETCH" (3230 instructions).
/// - `:13407` and `:13416`, "ATOMIC_DW_XCHG: register combinations" (3210
///   instructions) and "ATOMIC_DW_CMPXCHG: register combinations" (3193
///   instructions).
/// - `:13426` to `:13489`, the same eight operations of "ATOMIC_W_ADD: register
///   combinations" to "ATOMIC_W_XOR_FETCH".
/// - `:13498` and `:13507`, "ATOMIC_W_XCHG: register combinations" (3210
///   instructions) and "ATOMIC_W_CMPXCHG: register combinations" (3293
///   instructions).
///
/// uBPF `validate` admits each program apart from "ATOMIC_W_CMPXCHG", whose
/// `BPF_ZEXT_REG` it ends (`Invalid immediate value 1 for opcode BC`). The
/// first group names `R0` for both registers, so `bpf_check` walks the
/// privileged loader into `r1 = mem; r1 <op>= r10` at once: it ends the
/// 64-bit `BPF_ADD`, `BPF_AND`, `BPF_OR` and `BPF_XOR` with and without
/// `BPF_FETCH` there (`math between fp pointer and 81985529216486895 is not
/// allowed`, `check_reg_sane_offset_scalar`, `kernel/bpf/verifier.c:14218`),
/// ends the 32-bit `BPF_AND`, `BPF_OR` and `BPF_XOR` with and without
/// `BPF_FETCH` (`R1 bitwise operator &= on pointer prohibited`, `:14795`),
/// walks the 32-bit `BPF_ADD` to `r10 + 0x01234567`, a pointer the
/// privileged loader compares, and ends "ATOMIC_W_CMPXCHG" before it walks a
/// path (`BPF_MOV uses reserved fields`, `:19075`). The kernel and uBPF load
/// "ATOMIC_DW_XCHG", "ATOMIC_DW_CMPXCHG", "ATOMIC_W_ADD", "ATOMIC_W_ADD_FETCH"
/// and "ATOMIC_W_XCHG"; uBPF loads the fourteen programs the kernel ends,
/// whose kernel readings stand under the name plus `_kernel`; both checkers
/// end "ATOMIC_W_CMPXCHG", a body of the instructions before its first
/// `BPF_ZEXT_REG` and [`ended`] in its place.
const _: () = {
    /// The value the group compares `r0` with: the value of memory for
    /// `BPF_CMPXCHG`, nothing where `r0` names `rd` or `rs`, and `~mem`
    /// elsewhere.
    const fn compared(rd: u32, rs: u32, cmpxchg: bool, mem: u64) -> u64 {
        if cmpxchg {
            mem
        } else if rd == 0 || rs == 0 {
            0
        } else {
            !mem
        }
    }

    /// The value the group compares `rs` with: nothing where `rs` names `r0`
    /// for `BPF_CMPXCHG` or names `rd` for an atomic that leaves `rs` in
    /// place, `upd` for `BPF_CMPXCHG` and the plain atomics, and `mem` for a
    /// fetching one.
    const fn source(
        rd: u32,
        rs: u32,
        cmpxchg: bool,
        fetch: bool,
        mem: u64,
        upd: u64,
    ) -> u64 {
        if (rs == 0 && cmpxchg) || (rs == rd && (cmpxchg || !fetch)) {
            0
        } else if cmpxchg || !fetch {
            upd
        } else {
            mem
        }
    }

    /// Whether the group compares `rd` with `r10`.
    const fn destination(rd: u32, rs: u32, cmpxchg: bool, fetch: bool) -> bool {
        !(rd == 0 && cmpxchg) && !(rd == rs && fetch)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro atomic {
        (DW plain $method:ident $slot:ident $r0:ident $rs:ident) => {
            $slot.$method($rs, Relaxed);
        },
        (DW fetch $method:ident $slot:ident $r0:ident $rs:ident) => {
            $rs = $slot.$method($rs, SeqCst);
        },
        (DW xchg $method:ident $slot:ident $r0:ident $rs:ident) => {
            $rs = $slot.swap($rs, SeqCst);
        },
        (DW cmpxchg $method:ident $slot:ident $r0:ident $rs:ident) => {
            $r0 = $slot.compare_exchange($r0, $rs, SeqCst, SeqCst).unwrap_or_else(identity);
        },
        (W plain $method:ident $slot:ident $r0:ident $rs:ident) => {
            $slot.$method(low32($rs), Relaxed);
        },
        (W fetch $method:ident $slot:ident $r0:ident $rs:ident) => {
            $rs = u64::from($slot.$method(low32($rs), SeqCst));
        },
        (W xchg $method:ident $slot:ident $r0:ident $rs:ident) => {
            $rs = u64::from($slot.swap(low32($rs), SeqCst));
        },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro kind {
        (plain) => { (false, false) },
        (fetch) => { (false, true) },
        (xchg) => { (false, true) },
        (cmpxchg) => { (true, true) },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro aliased {
        (add $r1:ident $r10:ident $mem:literal) => {
            $r1 = $mem;
            $r1 = address($r10.wrapping_add(offset($r1)));
        },
        (and $r1:ident $r10:ident $mem:literal) => {
            $r1 = $mem;
            $r1 &= address($r10);
        },
        (or $r1:ident $r10:ident $mem:literal) => {
            $r1 = $mem;
            $r1 |= address($r10);
        },
        (xor $r1:ident $r10:ident $mem:literal) => {
            $r1 = $mem;
            $r1 ^= address($r10);
        },
        (frame $r1:ident $r10:ident $mem:literal) => {
            $r1 = address($r10);
        },
        (memory $r1:ident $r10:ident $mem:literal) => {
            $r1 = $mem;
        },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro width {
        (DW store $value:expr) => { $value },
        (W store $value:expr) => { low32($value) },
        (DW load $value:expr) => { $value },
        (W load $value:expr) => { u64::from($value) },
        (DW differs $x:expr, $y:expr) => { $x != $y },
        (W differs $x:expr, $y:expr) => { low32($x) != low32($y) },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro program {
        (
            $width:ident $slot:ident $kind:ident $method:ident $alias:ident,
            $mem:literal, $upd:literal, $res:expr
        ) => {{
            let slot = $slot::new(0);
            let r10 = slot.as_ptr().cast::<u8>().wrapping_add(8);
            let mut r0: u64;
            let mut r1: u64;
            let mut r2: u64;
            let mut r3: u64;
            let mut r4: u64;
            let mut r5: u64;
            let mut r6: u64;
            let mut r7: u64;
            let mut r8: u64;
            let mut r9: u64;
            program!(@rd ($width $kind $method $alias, $mem, $upd, $res) (slot r10 r0 r1)
                [r0 0 r1 1 r2 2 r3 3 r4 4 r5 5 r6 6 r7 7 r8 8 r9 9]
                [r0 0 r1 1 r2 2 r3 3 r4 4 r5 5 r6 6 r7 7 r8 8 r9 9]);
            r0 = 1;
            r0
        }},
        (@rd $row:tt $frame:tt [$($rd:ident $rdi:literal)+] $sources:tt) => {
            $(program!(@rs $row $frame $rd $rdi $sources);)+
        },
        (
            @rs ($width:ident $kind:ident $method:ident $alias:ident, $mem:literal, $upd:literal, $res:expr)
            ($cell:ident $r10:ident $r0:ident $r1:ident)
            $rd:ident $rdi:literal [$($rs:ident $rsi:literal)+]
        ) => {
            $(
                $r0 = $mem;
                $cell.store(width!($width store $r0), Relaxed);
                $r0 = !$mem;
                $rs = $upd;
                $rd = address($r10);
                atomic!($width $kind $method $cell $r0 $rs);
                if const { compared($rdi, $rsi, kind!($kind).0, $mem) != 0 } {
                    if low32($r0) != low32(const { compared($rdi, $rsi, kind!($kind).0, $mem) }) {
                        return 2069;
                    }
                    $r0 >>= 32;
                    if low32($r0) != low32(const { compared($rdi, $rsi, kind!($kind).0, $mem) >> 32 }) {
                        return 2074;
                    }
                }
                if const { source($rdi, $rsi, kind!($kind).0, kind!($kind).1, $mem, $upd) != 0 } {
                    if low32($rs)
                        != low32(const { source($rdi, $rsi, kind!($kind).0, kind!($kind).1, $mem, $upd) })
                    {
                        return 2093;
                    }
                    $rs >>= 32;
                    if low32($rs)
                        != low32(const {
                            source($rdi, $rsi, kind!($kind).0, kind!($kind).1, $mem, $upd) >> 32
                        })
                    {
                        return 2098;
                    }
                }
                if const { destination($rdi, $rsi, kind!($kind).0, kind!($kind).1) } {
                    if $rd != address($r10) {
                        return 2106;
                    }
                }
                if const { $rdi != $rsi } {
                    $r1 = const { $res };
                } else {
                    aliased!($alias $r1 $r10 $mem);
                }
                $r0 = width!($width load $cell.load(Relaxed));
                if width!($width differs $r0, $r1) {
                    return 2127;
                }
            )+
        },
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro loaded($($line:literal $name:ident: $width:ident $slot:ident $kind:ident $method:ident $alias:ident, $mem:literal, $upd:literal, $res:expr;)+) {
        $(
            #[allow(unused_assignments)]
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                program!($width $slot $kind $method $alias, $mem, $upd, $res)
            }
        )+

        pending!($($name),+ => [EBPF, LinuxSafe, XDP]);
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro parted($($line:literal $name:ident / $kernel:ident: $width:ident $slot:ident $kind:ident $method:ident $alias:ident, $mem:literal, $upd:literal, $res:expr;)+) {
        $(
            #[allow(unused_assignments)]
            #[inline(never)]
            fn $name() -> u64 {
                program!($width $slot $kind $method $alias, $mem, $upd, $res)
            }

            #[allow(unused_assignments)]
            #[inline(never)]
            fn $kernel(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                program!($width $slot $kind $method $alias, $mem, $upd, $res)
            }
        )+

        holds!($($name),+ => [EBPF]);
        breaks!($($kernel),+ => [LinuxSafe, XDP]);
    }

    parted! {
        13335 atomic_dw_add_register_combinations / atomic_dw_add_register_combinations_kernel:
            DW AtomicU64 plain fetch_add add, 0x0123456789abcdef, 0xfedcba9876543210,
            0x0123456789abcdef_u64.wrapping_add(0xfedcba9876543210);
        13344 atomic_dw_and_register_combinations / atomic_dw_and_register_combinations_kernel:
            DW AtomicU64 plain fetch_and and, 0x0123456789abcdef, 0xfedcba9876543210,
            0x0123456789abcdef_u64 & 0xfedcba9876543210;
        13353 atomic_dw_or_register_combinations / atomic_dw_or_register_combinations_kernel:
            DW AtomicU64 plain fetch_or or, 0x0123456789abcdef, 0xfedcba9876543210,
            0x0123456789abcdef_u64 | 0xfedcba9876543210;
        13362 atomic_dw_xor_register_combinations / atomic_dw_xor_register_combinations_kernel:
            DW AtomicU64 plain fetch_xor xor, 0x0123456789abcdef, 0xfedcba9876543210,
            0x0123456789abcdef_u64 ^ 0xfedcba9876543210;
        13371 atomic_dw_add_fetch_register_combinations
            / atomic_dw_add_fetch_register_combinations_kernel:
            DW AtomicU64 fetch fetch_add add, 0x0123456789abcdef, 0xfedcba9876543210,
            0x0123456789abcdef_u64.wrapping_add(0xfedcba9876543210);
        13380 atomic_dw_and_fetch_register_combinations
            / atomic_dw_and_fetch_register_combinations_kernel:
            DW AtomicU64 fetch fetch_and and, 0x0123456789abcdef, 0xfedcba9876543210,
            0x0123456789abcdef_u64 & 0xfedcba9876543210;
        13389 atomic_dw_or_fetch_register_combinations
            / atomic_dw_or_fetch_register_combinations_kernel:
            DW AtomicU64 fetch fetch_or or, 0x0123456789abcdef, 0xfedcba9876543210,
            0x0123456789abcdef_u64 | 0xfedcba9876543210;
        13398 atomic_dw_xor_fetch_register_combinations
            / atomic_dw_xor_fetch_register_combinations_kernel:
            DW AtomicU64 fetch fetch_xor xor, 0x0123456789abcdef, 0xfedcba9876543210,
            0x0123456789abcdef_u64 ^ 0xfedcba9876543210;
        13435 atomic_w_and_register_combinations / atomic_w_and_register_combinations_kernel:
            W AtomicU32 plain fetch_and and, 0x01234567, 0x76543210, 0x01234567_u64 & 0x76543210;
        13444 atomic_w_or_register_combinations / atomic_w_or_register_combinations_kernel:
            W AtomicU32 plain fetch_or or, 0x01234567, 0x76543210, 0x01234567_u64 | 0x76543210;
        13453 atomic_w_xor_register_combinations / atomic_w_xor_register_combinations_kernel:
            W AtomicU32 plain fetch_xor xor, 0x01234567, 0x76543210, 0x01234567_u64 ^ 0x76543210;
        13471 atomic_w_and_fetch_register_combinations
            / atomic_w_and_fetch_register_combinations_kernel:
            W AtomicU32 fetch fetch_and and, 0x01234567, 0x76543210, 0x01234567_u64 & 0x76543210;
        13480 atomic_w_or_fetch_register_combinations
            / atomic_w_or_fetch_register_combinations_kernel:
            W AtomicU32 fetch fetch_or or, 0x01234567, 0x76543210, 0x01234567_u64 | 0x76543210;
        13489 atomic_w_xor_fetch_register_combinations
            / atomic_w_xor_fetch_register_combinations_kernel:
            W AtomicU32 fetch fetch_xor xor, 0x01234567, 0x76543210, 0x01234567_u64 ^ 0x76543210;
    }

    loaded! {
        13407 atomic_dw_xchg_register_combinations:
            DW AtomicU64 xchg swap frame, 0x0123456789abcdef, 0xfedcba9876543210,
            0xfedcba9876543210_u64;
        13416 atomic_dw_cmpxchg_register_combinations:
            DW AtomicU64 cmpxchg compare_exchange memory, 0x0123456789abcdef, 0xfedcba9876543210,
            0x0123456789abcdef_u64;
        13426 atomic_w_add_register_combinations:
            W AtomicU32 plain fetch_add add, 0x01234567, 0x76543210,
            0x01234567_u64.wrapping_add(0x76543210);
        13462 atomic_w_add_fetch_register_combinations:
            W AtomicU32 fetch fetch_add add, 0x01234567, 0x76543210,
            0x01234567_u64.wrapping_add(0x76543210);
        13498 atomic_w_xchg_register_combinations:
            W AtomicU32 xchg swap frame, 0x01234567, 0x76543210, 0x76543210_u64;
    }

    #[inline(never)]
    fn atomic_w_cmpxchg_register_combinations(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let slot = AtomicU32::new(0);
        let r10 = slot.as_ptr().cast::<u8>().wrapping_add(8);
        let r0: u64 = 0x01234567;
        slot.store(low32(r0), Relaxed);
        let _r0: u64 = !0x01234567;
        let _r0: u64 = 0x76543210;
        let r0 = address(r10);
        let _r0 = slot
            .compare_exchange(low32(r0), low32(r0), SeqCst, SeqCst)
            .unwrap_or_else(identity);
        ended()
    }

    breaks!(atomic_w_cmpxchg_register_combinations => [EBPF, LinuxSafe, XDP]);
};
