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

    pending!(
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
        dest_pointer_in_r0_succeed,
        dest_pointer_in_r0_succeed_check_2,
        dest_pointer_in_r0_succeed_check_4,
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
        store_release_leak_pointer_to_stack_unprivileged,
        store_release_leak_pointer_to_map,
        => [LinuxSafe, XDP]
    );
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
    pending!(cmpxchg => [LinuxSafe, XDP]);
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

    pending!(sub => [LinuxSafe, XDP]);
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
