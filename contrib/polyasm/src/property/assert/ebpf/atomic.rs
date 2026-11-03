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
    fn bpf_atomic_and_without_fetch() -> u64 {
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
    fn bpf_atomic_and_with_fetch() -> u64 {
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
    fn bpf_atomic_and_with_fetch_32bit() -> u64 {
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
    fn bpf_atomic_and_with_fetch_r0_as_source_reg() -> u64 {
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

    holds!(bpf_atomic_and_without_fetch, bpf_atomic_and_with_fetch, bpf_atomic_and_with_fetch_32bit, bpf_atomic_and_with_fetch_r0_as_source_reg => [LinuxSafe, XDP]);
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
    fn bpf_atomic_or_without_fetch() -> u64 {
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
    fn bpf_atomic_or_with_fetch() -> u64 {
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
    fn bpf_atomic_or_with_fetch_32bit() -> u64 {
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
    fn bpf_w_atomic_fetch_or_should_zero_top_32_bits() -> u64 {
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
    fn bpf_atomic_xor_without_fetch() -> u64 {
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
    fn bpf_atomic_xor_with_fetch() -> u64 {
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
    fn bpf_atomic_xor_with_fetch_32bit() -> u64 {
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

    holds!(bpf_atomic_or_without_fetch, bpf_atomic_or_with_fetch, bpf_atomic_or_with_fetch_32bit, bpf_w_atomic_fetch_or_should_zero_top_32_bits, bpf_atomic_xor_without_fetch, bpf_atomic_xor_with_fetch, bpf_atomic_xor_with_fetch_32bit => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/atomic_bounds.c:1`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bounds_propagation_mem_reg() -> u64 {
        let r0: u64 = 0;
        let a = AtomicU64::new(r0);
        let mut r1: u64 = 1;
        r1 = a.fetch_add(r1, SeqCst);
        if r1 != 0 {
            loop {}
        }
        r0
    }

    holds!(bpf_atomic_bounds_propagation_mem_reg => [LinuxSafe, XDP]);
};

/// `verifier/atomic_xchg.c:1` and `:24`, "atomic exchange smoketest - 64bit"
/// and "- 32bit": exchanging 4 into the slot holding 3 answers 3 and leaves
/// 4. `.result = ACCEPT`: the kernel loads both programs for both loaders.
const _: () = {
    #[inline(never)]
    fn atomic_exchange_smoketest_64bit() -> u64 {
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
    fn atomic_exchange_smoketest_32bit() -> u64 {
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

    holds!(atomic_exchange_smoketest_64bit, atomic_exchange_smoketest_32bit => [LinuxSafe, XDP]);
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
    fn atomic_compare_and_exchange_smoketest_64bit() -> u64 {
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
    fn atomic_compare_and_exchange_smoketest_32bit() -> u64 {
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
    fn can_t_use_cmpxchg_on_uninit_src_reg() -> u64 {
        let _val = AtomicU64::new(3);
        let _r0: u64 = 3;
        ended()
    }

    #[inline(never)]
    fn bpf_w_cmpxchg_should_zero_top_32_bits() -> u64 {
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

    holds!(atomic_compare_and_exchange_smoketest_64bit, atomic_compare_and_exchange_smoketest_32bit, bpf_w_cmpxchg_should_zero_top_32_bits => [LinuxSafe, XDP]);
    breaks!(can_t_use_cmpxchg_on_uninit_src_reg => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/atomic_cmpxchg.c:97`.
const _: () = {
    #[inline(never)]
    fn dest_pointer_in_r0_fail() -> u64 {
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
    fn dest_pointer_in_r0_succeed() -> u64 {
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
    fn dest_pointer_in_r0_succeed_check_2() -> u64 {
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
    fn dest_pointer_in_r0_succeed_check_3() -> u64 {
        let mut val: *const u8 = core::ptr::null();
        let r10 = (&raw const val).cast::<u8>().wrapping_add(8);
        let r0 = address(r10);
        val = r10;
        let r5 = address(r10);
        // This four-byte atomic consumes only half of a pointer-typed spill.
        let half = unsafe { AtomicU32::from_ptr((&raw mut val).cast::<u32>()) };
        let _r0 = half
            .compare_exchange(low32(r0), low32(r5), SeqCst, SeqCst)
            .unwrap_or_else(identity);
        0
    }

    #[inline(never)]
    fn dest_pointer_in_r0_succeed_check_4() -> u64 {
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
    fn dest_pointer_in_r0_succeed_check_5() -> u64 {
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

    holds!(dest_pointer_in_r0_fail, dest_pointer_in_r0_succeed_check_4 => [LinuxSafe, XDP]);
    holds!(dest_pointer_in_r0_succeed, dest_pointer_in_r0_succeed_check_2 => [LinuxSafe, XDP]);
    breaks!(dest_pointer_in_r0_succeed_check_3, dest_pointer_in_r0_succeed_check_5 => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/atomic_fetch_add.c:1`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_fetch_add_smoketest_64bit() -> u64 {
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
    fn bpf_atomic_fetch_add_smoketest_32bit() -> u64 {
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
    fn can_t_use_atm_fetch_add_on_frame_pointer() -> u64 {
        let _r0: u64 = 0;
        let _val = AtomicU64::new(3);
        ended()
    }

    #[inline(never)]
    fn can_t_use_atm_fetch_add_on_uninit_src_reg() -> u64 {
        let _r0: u64 = 0;
        let _val = AtomicU64::new(3);
        ended()
    }

    #[inline(never)]
    fn can_t_use_atm_fetch_add_on_uninit_dst_reg() -> u64 {
        let _r0: u64 = 0;
        ended()
    }

    holds!(bpf_atomic_fetch_add_smoketest_64bit, bpf_atomic_fetch_add_smoketest_32bit => [LinuxSafe, XDP]);
    breaks!(can_t_use_atm_fetch_add_on_frame_pointer, can_t_use_atm_fetch_add_on_uninit_src_reg, can_t_use_atm_fetch_add_on_uninit_dst_reg => [LinuxSafe, XDP]);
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
            fn $name() -> u64 {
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
                fn $name() -> u64 {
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
    fn xadd_w_check_unaligned_stack() -> u64 {
        let r0: u64 = 1;
        let _val = AtomicU64::new(r0);
        ended()
    }

    #[inline(never)]
    fn xadd_w_check_unaligned_map(value: Option<&mut [u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(_value) = value else {
            return 0;
        };
        let _r1: u64 = 1;
        ended()
    }

    #[inline(never)]
    fn xadd_w_check_unaligned_pkt(packet: &mut [u8]) -> u64 {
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

    breaks!(xadd_w_check_unaligned_stack, xadd_w_check_unaligned_map, xadd_w_check_unaligned_pkt => [LinuxSafe, XDP]);
};

/// `progs/verifier_xadd.c:82` and `:103`, "xadd/w check whether src/dst got
/// mangled, 1" and "2": `r0 = 1` stored at `r10 - 8` (8 or 4 bytes) takes
/// two atomic adds of `r0`, which leave `r0` and the copy of `r10` in place
/// and the slot at 3. `SEC("tc") __success __retval(3)`: the kernel loads
/// both programs.
const _: () = {
    #[inline(never)]
    fn src_dst_got_mangled_1() -> u64 {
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
    fn src_dst_got_mangled_2() -> u64 {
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

/// Scalar and memory operations from `progs/verifier_load_acquire.c:12`,
/// `progs/verifier_store_release.c:11`.
const _: () = {
    #[inline(never)]
    fn load_acquire_8() -> u64 {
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
    fn load_acquire_16() -> u64 {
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
    fn load_acquire_32() -> u64 {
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
    fn load_acquire_64() -> u64 {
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
    fn store_release_8() -> u64 {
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
    fn store_release_16() -> u64 {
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
    fn store_release_32() -> u64 {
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
    fn store_release_64() -> u64 {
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

    holds!(load_acquire_32, load_acquire_64, store_release_32, store_release_64, load_acquire_8, load_acquire_16, store_release_8, store_release_16 => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_load_acquire.c:138`.
const _: () = {
    #[inline(never)]
    fn load_acquire_from_pkt_pointer(packet: &mut [u8]) -> u64 {
        let r3 = packet.len();
        let r2 = packet.as_mut_ptr();
        if 8 < r3 {
            // SAFETY: the load-acquire reads 1 byte of the 8 the check
            // opens.
            let _r0 = unsafe { AtomicU8::from_ptr(r2) }.load(Acquire);
        }
        0
    }

    breaks!(load_acquire_from_pkt_pointer => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_store_release.c:151`.
const _: () = {
    #[inline(never)]
    fn store_release_to_pkt_pointer(packet: &mut [u8]) -> u64 {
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

    breaks!(store_release_to_pkt_pointer => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_store_release.c:226`.
const _: () = {
    #[inline(never)]
    fn store_release_leak_pointer_to_stack(context: &[u64; 24]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let slot = AtomicU64::new(0);
        slot.store(address(context), Release);
        0
    }

    #[inline(never)]
    fn store_release_leak_pointer_to_map(
        context: &[u64; 24],
        value: Option<&mut [u64; 1]>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let _key: u64 = 0;
        if let Some(value) = value {
            // SAFETY: the store-release writes the 8 bytes of the value.
            unsafe {
                AtomicU64::from_ptr(
                    value.as_mut_ptr().cast::<u8>().cast::<u64>(),
                )
            }
            .store(address(r6), Release);
        }
        0
    }

    // The matching negative path shifts the atomic address by one byte.
    #[inline(never)]
    fn store_release_leak_pointer_to_map_misaligned(
        context: &[u64; 24],
        value: Option<&mut [u64; 2]>,
    ) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let r6 = context;
        let _key: u64 = 0;
        if let Some(value) = value {
            // The eight-byte storage starts one byte after a word boundary.
            unsafe {
                AtomicU64::from_ptr(
                    value
                        .as_mut_ptr()
                        .cast::<u8>()
                        .wrapping_add(1)
                        .cast::<u64>(),
                )
            }
            .store(address(r6), Release);
        }
        0
    }

    holds!(store_release_leak_pointer_to_stack, store_release_leak_pointer_to_map => [LinuxSafe, XDP]);

    breaks!(store_release_leak_pointer_to_map_misaligned => [LinuxSafe, XDP]);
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
    fn sub() -> u64 {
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
    fn dummy_test() -> u64 {
        0
    }

    holds!(dummy_test => [LinuxSafe, XDP]);
};

const _: () = {
    #[inline(never)]
    fn dummy_test() -> u64 {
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
    fn atomic_validate_kernel() -> u64 {
        let _r0 = u64::from(0_u32);
        ended()
    }

    breaks!(atomic_validate => [EBPF]);
    breaks!(atomic_validate_kernel => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9136`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_add_test_0x12_0xab_0xbd() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_add_test_side_effects_r10_0x12_0xab_0xbd() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_add_test_side_effects_r0_0x12_0xab_0xbd() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_add_test_fetch_0x12_0xab_0xbd() -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_add(low32(r3), Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_0x12_0xab_0xbd() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbd()
    -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbd()
    -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_fetch_0x12_0xab_0xbd() -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let r3 = u64::from(slot.fetch_add(low32(r3), SeqCst));
        let r0 = u64::from(low32(r3));
        r0
    }

    holds!(bpf_atomic_bpf_w_bpf_add_test_0x12_0xab_0xbd, bpf_atomic_bpf_w_bpf_add_test_fetch_0x12_0xab_0xbd, bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_0x12_0xab_0xbd, bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_fetch_0x12_0xab_0xbd => [EBPF, LinuxSafe, XDP]);
    holds!(bpf_atomic_bpf_w_bpf_add_test_side_effects_r10_0x12_0xab_0xbd, bpf_atomic_bpf_w_bpf_add_test_side_effects_r0_0x12_0xab_0xbd, bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbd, bpf_atomic_bpf_w_bpf_add_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbd => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9146`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_add_test_0x12_0xab_0xbd() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_add_test_side_effects_r0_0x12_0xab_0xbd() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_add_test_fetch_0x12_0xab_0xbd() -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_add(r3, Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_0x12_0xab_0xbd() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbd()
    -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_fetch_0x12_0xab_0xbd() -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        let r3 = slot.fetch_add(r3, SeqCst);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_and_test_0x12_0xab_0x02() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_and_test_side_effects_r10_0x12_0xab_0x02() -> u64 {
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

    holds!(bpf_atomic_bpf_dw_bpf_add_test_0x12_0xab_0xbd, bpf_atomic_bpf_dw_bpf_add_test_fetch_0x12_0xab_0xbd, bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_0x12_0xab_0xbd, bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_fetch_0x12_0xab_0xbd, bpf_atomic_bpf_w_bpf_and_test_0x12_0xab_0x02 => [EBPF, LinuxSafe, XDP]);
    holds!(bpf_atomic_bpf_dw_bpf_add_test_side_effects_r0_0x12_0xab_0xbd, bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbd, bpf_atomic_bpf_w_bpf_and_test_side_effects_r10_0x12_0xab_0x02 => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9158`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_and_test_side_effects_r0_0x12_0xab_0x02() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_and_test_fetch_0x12_0xab_0x02() -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_and(low32(r3), Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_0x12_0xab_0x02() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_side_effects_r10_0x12_0xab_0x02()
    -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_side_effects_r0_0x12_0xab_0x02()
    -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_fetch_0x12_0xab_0x02() -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let r3 = u64::from(slot.fetch_and(low32(r3), SeqCst));
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_and_test_0x12_0xab_0x02() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_and_test_side_effects_r0_0x12_0xab_0x02() -> u64 {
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

    holds!(bpf_atomic_bpf_w_bpf_and_test_fetch_0x12_0xab_0x02, bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_0x12_0xab_0x02, bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_fetch_0x12_0xab_0x02, bpf_atomic_bpf_dw_bpf_and_test_0x12_0xab_0x02 => [EBPF, LinuxSafe, XDP]);
    holds!(bpf_atomic_bpf_w_bpf_and_test_side_effects_r0_0x12_0xab_0x02, bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_side_effects_r10_0x12_0xab_0x02, bpf_atomic_bpf_w_bpf_and_bpf_fetch_test_side_effects_r0_0x12_0xab_0x02, bpf_atomic_bpf_dw_bpf_and_test_side_effects_r0_0x12_0xab_0x02 => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9169`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_and_test_fetch_0x12_0xab_0x02() -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_and(r3, Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_0x12_0xab_0x02() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_side_effects_r0_0x12_0xab_0x02()
    -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_fetch_0x12_0xab_0x02() -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        let r3 = slot.fetch_and(r3, SeqCst);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_or_test_0x12_0xab_0xbb() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_or_test_side_effects_r10_0x12_0xab_0xbb() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_or_test_side_effects_r0_0x12_0xab_0xbb() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_or_test_fetch_0x12_0xab_0xbb() -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_or(low32(r3), Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    holds!(bpf_atomic_bpf_dw_bpf_and_test_fetch_0x12_0xab_0x02, bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_0x12_0xab_0x02, bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_fetch_0x12_0xab_0x02, bpf_atomic_bpf_w_bpf_or_test_0x12_0xab_0xbb, bpf_atomic_bpf_w_bpf_or_test_fetch_0x12_0xab_0xbb => [EBPF, LinuxSafe, XDP]);
    holds!(bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_side_effects_r0_0x12_0xab_0x02, bpf_atomic_bpf_w_bpf_or_test_side_effects_r10_0x12_0xab_0xbb, bpf_atomic_bpf_w_bpf_or_test_side_effects_r0_0x12_0xab_0xbb => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9181`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_0x12_0xab_0xbb() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbb()
    -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbb()
    -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_fetch_0x12_0xab_0xbb() -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let r3 = u64::from(slot.fetch_or(low32(r3), SeqCst));
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_or_test_0x12_0xab_0xbb() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_or_test_side_effects_r0_0x12_0xab_0xbb() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_or_test_fetch_0x12_0xab_0xbb() -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_or(r3, Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_0x12_0xab_0xbb() -> u64 {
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

    holds!(bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_0x12_0xab_0xbb, bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_fetch_0x12_0xab_0xbb, bpf_atomic_bpf_dw_bpf_or_test_0x12_0xab_0xbb, bpf_atomic_bpf_dw_bpf_or_test_fetch_0x12_0xab_0xbb, bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_0x12_0xab_0xbb => [EBPF, LinuxSafe, XDP]);
    holds!(bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbb, bpf_atomic_bpf_w_bpf_or_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbb, bpf_atomic_bpf_dw_bpf_or_test_side_effects_r0_0x12_0xab_0xbb => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9193`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbb()
    -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_fetch_0x12_0xab_0xbb() -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        let r3 = slot.fetch_or(r3, SeqCst);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xor_test_0x12_0xab_0xb9() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_xor_test_side_effects_r10_0x12_0xab_0xb9() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_xor_test_side_effects_r0_0x12_0xab_0xb9() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_xor_test_fetch_0x12_0xab_0xb9() -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        slot.fetch_xor(low32(r3), Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_0x12_0xab_0xb9() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_side_effects_r10_0x12_0xab_0xb9()
    -> u64 {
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

    holds!(bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_fetch_0x12_0xab_0xbb, bpf_atomic_bpf_w_bpf_xor_test_0x12_0xab_0xb9, bpf_atomic_bpf_w_bpf_xor_test_fetch_0x12_0xab_0xb9, bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_0x12_0xab_0xb9 => [EBPF, LinuxSafe, XDP]);
    holds!(bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_side_effects_r0_0x12_0xab_0xbb, bpf_atomic_bpf_w_bpf_xor_test_side_effects_r10_0x12_0xab_0xb9, bpf_atomic_bpf_w_bpf_xor_test_side_effects_r0_0x12_0xab_0xb9, bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_side_effects_r10_0x12_0xab_0xb9 => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9203`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_side_effects_r0_0x12_0xab_0xb9()
    -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_fetch_0x12_0xab_0xb9() -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let r3 = u64::from(slot.fetch_xor(low32(r3), SeqCst));
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xor_test_0x12_0xab_0xb9() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_xor_test_side_effects_r0_0x12_0xab_0xb9() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_xor_test_fetch_0x12_0xab_0xb9() -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        slot.fetch_xor(r3, Relaxed);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_0x12_0xab_0xb9() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_side_effects_r0_0x12_0xab_0xb9()
    -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_fetch_0x12_0xab_0xb9() -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        let r3 = slot.fetch_xor(r3, SeqCst);
        let r0 = u64::from(low32(r3));
        r0
    }

    holds!(bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_fetch_0x12_0xab_0xb9, bpf_atomic_bpf_dw_bpf_xor_test_0x12_0xab_0xb9, bpf_atomic_bpf_dw_bpf_xor_test_fetch_0x12_0xab_0xb9, bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_0x12_0xab_0xb9, bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_fetch_0x12_0xab_0xb9 => [EBPF, LinuxSafe, XDP]);
    holds!(bpf_atomic_bpf_w_bpf_xor_bpf_fetch_test_side_effects_r0_0x12_0xab_0xb9, bpf_atomic_bpf_dw_bpf_xor_test_side_effects_r0_0x12_0xab_0xb9, bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_side_effects_r0_0x12_0xab_0xb9 => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9216`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_xchg_test_0x12_xchg_0xab_0xab() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_xchg_test_side_effects_r10_0x12_xchg_0xab_0xab()
    -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_xchg_test_side_effects_r0_0x12_xchg_0xab_0xab()
    -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_xchg_test_fetch_0x12_xchg_0xab_0xab() -> u64 {
        let slot = AtomicU32::new(0);
        let r3: u64 = 0xbaadf00d000000ab;
        slot.store(18, Relaxed);
        let r3 = u64::from(slot.swap(low32(r3), SeqCst));
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xchg_test_0x12_xchg_0xab_0xab() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_xchg_test_side_effects_r0_0x12_xchg_0xab_0xab()
    -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_xchg_test_fetch_0x12_xchg_0xab_0xab() -> u64 {
        let slot = AtomicU64::new(0);
        let r3: u64 = 171;
        slot.store(18, Relaxed);
        let r3 = slot.swap(r3, SeqCst);
        let r0 = u64::from(low32(r3));
        r0
    }

    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_cmpxchg_test_successful_return() -> u64 {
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

    holds!(bpf_atomic_bpf_w_bpf_xchg_test_0x12_xchg_0xab_0xab, bpf_atomic_bpf_w_bpf_xchg_test_fetch_0x12_xchg_0xab_0xab, bpf_atomic_bpf_dw_bpf_xchg_test_0x12_xchg_0xab_0xab, bpf_atomic_bpf_dw_bpf_xchg_test_fetch_0x12_xchg_0xab_0xab, bpf_atomic_bpf_w_bpf_cmpxchg_test_successful_return => [EBPF, LinuxSafe, XDP]);
    holds!(bpf_atomic_bpf_w_bpf_xchg_test_side_effects_r10_0x12_xchg_0xab_0xab, bpf_atomic_bpf_w_bpf_xchg_test_side_effects_r0_0x12_xchg_0xab_0xab, bpf_atomic_bpf_dw_bpf_xchg_test_side_effects_r0_0x12_xchg_0xab_0xab => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9246`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_w_bpf_cmpxchg_test_successful_store() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_cmpxchg_test_failure_return() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_cmpxchg_test_failure_store() -> u64 {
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
    fn bpf_atomic_bpf_w_bpf_cmpxchg_test_side_effects() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_cmpxchg_test_successful_return() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_cmpxchg_test_successful_store() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_cmpxchg_test_failure_return() -> u64 {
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
    fn bpf_atomic_bpf_dw_bpf_cmpxchg_test_failure_store() -> u64 {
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

    holds!(bpf_atomic_bpf_w_bpf_cmpxchg_test_successful_store, bpf_atomic_bpf_w_bpf_cmpxchg_test_failure_return, bpf_atomic_bpf_w_bpf_cmpxchg_test_failure_store, bpf_atomic_bpf_w_bpf_cmpxchg_test_side_effects, bpf_atomic_bpf_dw_bpf_cmpxchg_test_successful_return, bpf_atomic_bpf_dw_bpf_cmpxchg_test_successful_store, bpf_atomic_bpf_dw_bpf_cmpxchg_test_failure_return, bpf_atomic_bpf_dw_bpf_cmpxchg_test_failure_store => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9379`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_cmpxchg_test_side_effects() -> u64 {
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

/// Scalar and memory operations from `lib/test_bpf.c:12192`.
const _: () = {
    #[inline(never)]
    fn atomic_bpf_dw_bpf_add_no_clobbering() -> u64 {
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
    fn atomic_bpf_dw_bpf_and_no_clobbering() -> u64 {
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
    fn atomic_bpf_dw_bpf_or_no_clobbering() -> u64 {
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
    fn atomic_bpf_dw_bpf_xor_no_clobbering() -> u64 {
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
    fn atomic_bpf_dw_bpf_add_bpf_fetch_no_clobbering() -> u64 {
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
    fn atomic_bpf_dw_bpf_and_bpf_fetch_no_clobbering() -> u64 {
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
    fn atomic_bpf_dw_bpf_or_bpf_fetch_no_clobbering() -> u64 {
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
    fn atomic_bpf_dw_bpf_xor_bpf_fetch_no_clobbering() -> u64 {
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

    holds!(atomic_bpf_dw_bpf_add_no_clobbering, atomic_bpf_dw_bpf_and_no_clobbering, atomic_bpf_dw_bpf_or_no_clobbering, atomic_bpf_dw_bpf_xor_no_clobbering, atomic_bpf_dw_bpf_add_bpf_fetch_no_clobbering, atomic_bpf_dw_bpf_and_bpf_fetch_no_clobbering, atomic_bpf_dw_bpf_or_bpf_fetch_no_clobbering, atomic_bpf_dw_bpf_xor_bpf_fetch_no_clobbering => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12200`.
const _: () = {
    #[inline(never)]
    fn atomic_bpf_dw_bpf_xchg_no_clobbering() -> u64 {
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
    fn atomic_bpf_dw_bpf_cmpxchg_no_clobbering() -> u64 {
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

    holds!(atomic_bpf_dw_bpf_xchg_no_clobbering, atomic_bpf_dw_bpf_cmpxchg_no_clobbering => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12203`.
const _: () = {
    #[inline(never)]
    fn atomic_bpf_w_bpf_add_no_clobbering() -> u64 {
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
    fn atomic_bpf_w_bpf_and_no_clobbering() -> u64 {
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
    fn atomic_bpf_w_bpf_or_no_clobbering() -> u64 {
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
    fn atomic_bpf_w_bpf_xor_no_clobbering() -> u64 {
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
    fn atomic_bpf_w_bpf_add_bpf_fetch_no_clobbering() -> u64 {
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
    fn atomic_bpf_w_bpf_and_bpf_fetch_no_clobbering() -> u64 {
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
    fn atomic_bpf_w_bpf_or_bpf_fetch_no_clobbering() -> u64 {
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
    fn atomic_bpf_w_bpf_xor_bpf_fetch_no_clobbering() -> u64 {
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

    holds!(atomic_bpf_w_bpf_add_no_clobbering, atomic_bpf_w_bpf_and_no_clobbering, atomic_bpf_w_bpf_or_no_clobbering, atomic_bpf_w_bpf_xor_no_clobbering, atomic_bpf_w_bpf_add_bpf_fetch_no_clobbering, atomic_bpf_w_bpf_and_bpf_fetch_no_clobbering, atomic_bpf_w_bpf_or_bpf_fetch_no_clobbering, atomic_bpf_w_bpf_xor_bpf_fetch_no_clobbering => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12211`.
const _: () = {
    #[inline(never)]
    fn atomic_bpf_w_bpf_xchg_no_clobbering() -> u64 {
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
    fn atomic_bpf_w_bpf_cmpxchg_no_clobbering() -> u64 {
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

    holds!(atomic_bpf_w_bpf_xchg_no_clobbering, atomic_bpf_w_bpf_cmpxchg_no_clobbering => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:12263`.
const _: () = {
    #[inline(never)]
    fn atomic_w_add_src_preserved_in_zext() -> u64 {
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

/// Scalar and memory operations from `lib/test_bpf.c:12264`.
const _: () = {
    #[inline(never)]
    fn atomic_w_and_src_preserved_in_zext() -> u64 {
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

/// Scalar and memory operations from `lib/test_bpf.c:12265`.
const _: () = {
    #[inline(never)]
    fn atomic_w_or_src_preserved_in_zext() -> u64 {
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

/// Scalar and memory operations from `lib/test_bpf.c:12266`.
const _: () = {
    #[inline(never)]
    fn atomic_w_xor_src_preserved_in_zext() -> u64 {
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

/// Scalar and memory operations from `lib/test_bpf.c:12270`.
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
    fn atomic_w_cmpxchg_src_preserved_in_zext_kernel() -> u64 {
        let r1: u64 = 0x123456789acbdef;
        let _r2 = r1;
        ended()
    }

    holds!(atomic_w_cmpxchg_src_preserved_in_zext => [EBPF]);
    breaks!(atomic_w_cmpxchg_src_preserved_in_zext_kernel => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9147`.
const _: () = {
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_add_test_side_effects_r10_0x12_0xab_0xbd() -> u64 {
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

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_add_test_side_effects_r10_0x12_0xab_0xbd_initialized()
    -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -36, 0);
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
    fn bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbd()
    -> u64 {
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

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbd_initialized()
    -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -36, 0);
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
    fn bpf_atomic_bpf_dw_bpf_and_test_side_effects_r10_0x12_0xab_0x02() -> u64 {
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

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_and_test_side_effects_r10_0x12_0xab_0x02_initialized()
    -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -36, 0);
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
    fn bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_side_effects_r10_0x12_0xab_0x02()
    -> u64 {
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

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_side_effects_r10_0x12_0xab_0x02_initialized()
    -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -36, 0);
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
    fn bpf_atomic_bpf_dw_bpf_or_test_side_effects_r10_0x12_0xab_0xbb() -> u64 {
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

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_or_test_side_effects_r10_0x12_0xab_0xbb_initialized()
    -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -36, 0);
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
    fn bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbb()
    -> u64 {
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

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbb_initialized()
    -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -36, 0);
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
    fn bpf_atomic_bpf_dw_bpf_xor_test_side_effects_r10_0x12_0xab_0xb9() -> u64 {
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

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xor_test_side_effects_r10_0x12_0xab_0xb9_initialized()
    -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -36, 0);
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
    fn bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_side_effects_r10_0x12_0xab_0xb9()
    -> u64 {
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

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_side_effects_r10_0x12_0xab_0xb9_initialized()
    -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -36, 0);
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
    fn bpf_atomic_bpf_dw_bpf_xchg_test_side_effects_r10_0x12_xchg_0xab_0xab()
    -> u64 {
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

    // The matching positive path writes every byte consumed below.
    #[inline(never)]
    fn bpf_atomic_bpf_dw_bpf_xchg_test_side_effects_r10_0x12_xchg_0xab_0xab_initialized()
    -> u64 {
        let mut frame = core::mem::MaybeUninit::<[u64; 5]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(40);
        let r1 = r10;
        let r0: u64 = 0xab;
        store32(r10, -36, 0);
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

    holds!(bpf_atomic_bpf_dw_bpf_add_test_side_effects_r10_0x12_0xab_0xbd_initialized, bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbd_initialized, bpf_atomic_bpf_dw_bpf_and_test_side_effects_r10_0x12_0xab_0x02_initialized, bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_side_effects_r10_0x12_0xab_0x02_initialized, bpf_atomic_bpf_dw_bpf_or_test_side_effects_r10_0x12_0xab_0xbb_initialized, bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbb_initialized, bpf_atomic_bpf_dw_bpf_xor_test_side_effects_r10_0x12_0xab_0xb9_initialized, bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_side_effects_r10_0x12_0xab_0xb9_initialized, bpf_atomic_bpf_dw_bpf_xchg_test_side_effects_r10_0x12_xchg_0xab_0xab_initialized => [EBPF, LinuxSafe, XDP]);

    breaks!(bpf_atomic_bpf_dw_bpf_add_test_side_effects_r10_0x12_0xab_0xbd => [EBPF, LinuxSafe, XDP]);

    breaks!(bpf_atomic_bpf_dw_bpf_add_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbd => [EBPF, LinuxSafe, XDP]);

    breaks!(bpf_atomic_bpf_dw_bpf_and_test_side_effects_r10_0x12_0xab_0x02 => [EBPF, LinuxSafe, XDP]);

    breaks!(bpf_atomic_bpf_dw_bpf_and_bpf_fetch_test_side_effects_r10_0x12_0xab_0x02 => [EBPF, LinuxSafe, XDP]);

    breaks!(bpf_atomic_bpf_dw_bpf_or_test_side_effects_r10_0x12_0xab_0xbb => [EBPF, LinuxSafe, XDP]);

    breaks!(bpf_atomic_bpf_dw_bpf_or_bpf_fetch_test_side_effects_r10_0x12_0xab_0xbb => [EBPF, LinuxSafe, XDP]);

    breaks!(bpf_atomic_bpf_dw_bpf_xor_test_side_effects_r10_0x12_0xab_0xb9 => [EBPF, LinuxSafe, XDP]);

    breaks!(bpf_atomic_bpf_dw_bpf_xor_bpf_fetch_test_side_effects_r10_0x12_0xab_0xb9 => [EBPF, LinuxSafe, XDP]);

    breaks!(bpf_atomic_bpf_dw_bpf_xchg_test_side_effects_r10_0x12_xchg_0xab_0xab => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:9036`.
const _: () = {
    #[inline(never)]
    fn stx_xadd_w_x_1_1_1() -> u64 {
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
    fn stx_xadd_dw_x_1_1_1() -> u64 {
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
    holds!(stx_xadd_w_x_1_1_1 => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:13607`.
const _: () = {
    #[inline(never)]
    fn atomic_dw_cmpxchg_all_operand_magnitudes() -> u64 {
        ended()
    }

    #[inline(never)]
    fn atomic_dw_cmpxchg_all_operand_magnitudes_kernel() -> u64 {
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
    fn atomic_w_cmpxchg_all_operand_magnitudes() -> u64 {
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
    holds!(atomic_dw_cmpxchg_all_operand_magnitudes_kernel => [LinuxSafe, XDP]);
    breaks!(atomic_w_cmpxchg_all_operand_magnitudes => [EBPF, LinuxSafe, XDP]);
};

/// Scalar and memory operations from `lib/test_bpf.c:13335`.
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
            fn $name() -> u64 {
                program!($width $slot $kind $method $alias, $mem, $upd, $res)
            }
        )+

        holds!($($name), + => [EBPF, LinuxSafe, XDP]);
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
    fn atomic_w_cmpxchg_register_combinations() -> u64 {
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
