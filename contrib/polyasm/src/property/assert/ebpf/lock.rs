//! Locks: the regions a program opens with `bpf_spin_lock`,
//! `bpf_res_spin_lock` (and its `irqsave` form), `bpf_local_irq_save` and
//! `bpf_preempt_disable`, which the kernel requires it to close on every
//! path before `exit`, in the reverse order of opening, on the same lock
//! and flag slot it opened them with; the accesses to the lock field, the
//! calls, the legacy loads and the sleepable helpers, kfuncs and global
//! functions the kernel ends inside such a region; and the lock arguments it
//! ends outside a map value or an allocated object.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_spin_lock.c`: "spin_lock: test1 success", "...: test2
//!   direct ld/st", "...: test3 direct ld/st", "...: test4 direct ld/st", "...:
//!   test5 call within a locked region", "...: test6 missing unlock", "...:
//!   test7 unlock without lock", "...: test8 double lock", "...: test9
//!   different lock", "...: test10 lock in subprog without unlock", "...:
//!   test11 ld_abs under lock", "...: regsafe compare reg->id for map value",
//!   "...: regsafe() check_ids() similar id mappings", "...: loop within a
//!   locked region", each under the name of its function.
//! - `progs/res_spin_lock_fail.c`: `res_spin_lock_arg`, `res_spin_lock_AA`,
//!   `res_spin_lock_cond_AA`, `res_spin_lock_mismatch_1`,
//!   `res_spin_lock_mismatch_2`, `res_spin_lock_irq_mismatch_1`,
//!   `res_spin_lock_irq_mismatch_2`, `res_spin_lock_ooo`,
//!   `res_spin_lock_ooo_irq`, `res_spin_lock_ooo_unlock`,
//!   `res_spin_lock_bad_off`, `res_spin_lock_var_off`,
//!   `res_spin_lock_no_lock_map`, `res_spin_lock_no_lock_kptr`.
//! - `progs/irq.c`: `irq_save_bad_arg`, `irq_restore_bad_arg`,
//!   `irq_restore_missing_2`, `irq_restore_missing_3`,
//!   `irq_restore_missing_3_minus_2`, `irq_restore_missing_1_subprog`,
//!   `irq_restore_missing_2_subprog`, `irq_restore_missing_3_subprog`,
//!   `irq_restore_missing_3_minus_2_subprog`, `irq_balance`, `irq_balance_n`,
//!   `irq_balance_subprog`, `irq_sleepable_helper`, `irq_sleepable_kfunc`,
//!   `irq_global_subprog`, `irq_restore_ooo`, `irq_restore_ooo_3`,
//!   `irq_restore_3_subprog`, `irq_restore_4_subprog`,
//!   `irq_restore_ooo_3_subprog`, `irq_restore_invalid`, `irq_save_invalid`,
//!   `irq_restore_iter`, `irq_save_iter`, `irq_flag_overwrite`,
//!   `irq_flag_overwrite_partial`, `irq_ooo_refs_array`,
//!   `irq_non_sleepable_global_subprog`, `irq_sleepable_helper_global_subprog`,
//!   `irq_sleepable_global_subprog_indirect`, `irq_ooo_lock_cond_inv`,
//!   `irq_wrong_kfunc_class_1`, `irq_wrong_kfunc_class_2`.
//! - `progs/preempt_lock.c`: `preempt_lock_missing_1`,
//!   `preempt_lock_missing_2`, `preempt_lock_missing_3`,
//!   `preempt_lock_missing_3_minus_2`, `preempt_lock_missing_1_subprog`,
//!   `preempt_lock_missing_2_subprog`,
//!   `preempt_lock_missing_2_minus_1_subprog`, `preempt_balance`,
//!   `preempt_balance_subprog_test`, `preempt_sleepable_helper`,
//!   `preempt_sleepable_get_stack`, `preempt_sleepable_get_task_stack`,
//!   `sleepable_get_stack`, `sleepable_get_task_stack`,
//!   `preempt_sleepable_kfunc`, `preempt_global_subprog_test`,
//!   `preempt_global_sleepable_helper_subprog`,
//!   `preempt_global_sleepable_kfunc_subprog`,
//!   `preempt_global_sleepable_subprog_indirect`.
//!
//! The value of `map_spin_lock` reads as the 8 bytes of `struct val` (`cnt`
//! 0, `l` 4), and a `struct bpf_res_spin_lock` global of a `.data.*`
//! section as a `&mut [u8; 4]` argument under its own name. An `unsigned
//! long` flag slot of the frame reads as a `MaybeUninit<u64>` local, handed
//! through `as_mut_ptr`.

use core::{mem::MaybeUninit, ptr};

use super::*;

/// The frame bytes of the key 0 at `r10 - 4` every `map_spin_lock` program
/// writes before its lookup.
#[inline(always)]
fn key_zero() -> [u8; 4] {
    [0; 4]
}

/// `progs/verifier_spin_lock.c:19` to `:133`, "spin_lock: test1 success" and
/// "...: test2 direct ld/st" to "...: test4 direct ld/st": past the null
/// check of the lookup of the key 0 in `map_spin_lock`, `bpf_spin_lock(r0 +
/// 4)`, a 4-byte load of `cnt` at `r6 + 0` (or of the lock at `r1 + 0` on
/// `r1 = r6 + 4`, 4 bytes at `r6 + 1`, 2 bytes at `r6 + 3`) and
/// `bpf_spin_unlock(r6 + 4)`, returning 0. `SEC("cgroup/skb")` with
/// `__success __failure_unpriv __msg_unpriv("") __retval(0)` and `__failure
/// __msg("cannot be accessed directly") __failure_unpriv __msg_unpriv("")`
/// (three times, two under `BPF_F_ANY_ALIGNMENT`): the kernel ends the four
/// loads for the unprivileged loader, and the last three for the privileged
/// loader too.
const _: () = {
    #[inline(never)]
    fn spin_lock_test1_success(value: Option<&mut [u8; 8]>) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_mut_ptr();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = load32(r6, 0);
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lock_test2_direct_ld_st(value: Option<&mut [u8; 8]>) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_mut_ptr();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = ended();
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lock_test3_direct_ld_st(value: Option<&mut [u8; 8]>) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_mut_ptr();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = ended();
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lock_test4_direct_ld_st(value: Option<&mut [u8; 8]>) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_mut_ptr();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = ended();
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    breaks!(
        spin_lock_test1_success,
        lock_test2_direct_ld_st,
        lock_test3_direct_ld_st,
        lock_test4_direct_ld_st,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_spin_lock.c:135` to `:323`, "spin_lock: test5 call within
/// a locked region" to "...: test10 lock in subprog without unlock": past the
/// null check, `bpf_get_prandom_u32()` between the lock and the unlock of `r0
/// + 4`; the unlock where the loaded `cnt` stands at 0 alone; the lock where
/// `r1 = r0 + 4` stands at 0 alone (the dead side), then the unlock; the lock
/// taken twice; the lock of the first of two lookups and the unlock of the
/// second; and the lock taken in a local function, the unlock in the
/// caller, which returns 1. `SEC("cgroup/skb")` with `__failure` and
/// `__msg("calls are not allowed")`, `__msg("BPF_EXIT instruction in main
/// prog cannot be used inside bpf_spin_lock-ed region")`, `__msg("without
/// taking a lock")`, `__msg("calls are not allowed")` and `__msg("unlock of
/// different lock")`, each with `__failure_unpriv`, and `__success
/// __failure_unpriv __msg_unpriv("")`: the kernel ends the six loads for the
/// unprivileged loader, and the first five for the privileged loader too.
const _: () = {
    #[inline(never)]
    fn call_within_a_locked_region(value: Option<&mut [u8; 8]>) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_mut_ptr();
        bpf_spin_lock(r6.wrapping_add(4));
        let _r0 = bpf_get_prandom_u32();
        let r1 = r6.wrapping_add(4);
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn spin_lock_test6_missing_unlock(value: Option<&mut [u8; 8]>) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_mut_ptr();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let r0 = load32(r6, 0);
        if r0 == 0 {
            bpf_spin_unlock(r1);
        }
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lock_test7_unlock_without_lock(value: Option<&mut [u8; 8]>) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_mut_ptr();
        let r1 = r6.wrapping_add(4);
        if r1.is_null() {
            bpf_spin_lock(r1);
        }
        let r1 = r6.wrapping_add(4);
        let _r0 = load32(r6, 0);
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn spin_lock_test8_double_lock(value: Option<&mut [u8; 8]>) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_mut_ptr();
        bpf_spin_lock(r6.wrapping_add(4));
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = load32(r6, 0);
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn spin_lock_test9_different_lock(
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = first else {
            return 0;
        };
        let r6 = r0.as_mut_ptr();
        let Some(r0) = second else {
            return 0;
        };
        let r7 = r0.as_mut_ptr();
        bpf_spin_lock(r6.wrapping_add(4));
        bpf_spin_unlock(r7.wrapping_add(4));
        bounded(0, 0, 1)
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn lock_in_subprog_without_unlock__1(r1: *mut u8) -> u64 {
        bpf_spin_lock(r1);
        0
    }

    #[inline(never)]
    fn lock_in_subprog_without_unlock(value: Option<&mut [u8; 8]>) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = r0.as_mut_ptr();
        lock_in_subprog_without_unlock__1(r6.wrapping_add(4));
        bpf_spin_unlock(r6.wrapping_add(4));
        bounded(1, 0, 1)
    }

    breaks!(
        call_within_a_locked_region,
        spin_lock_test6_missing_unlock,
        lock_test7_unlock_without_lock,
        spin_lock_test8_double_lock,
        spin_lock_test9_different_lock,
        lock_in_subprog_without_unlock,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_spin_lock.c:325` to `:557`, "spin_lock: test11 ld_abs
/// under lock", "...: regsafe compare reg->id for map value", "...: regsafe()
/// check_ids() similar id mappings" and "...: loop within a locked region": a
/// `tc` program loads `skb[0]` (`LD_ABS`) between the lock and the unlock;
/// locks the first of two lookups and unlocks the second where `skb->mark`
/// stands at 0; a `cgroup/skb` program locks the second of two lookups (and
/// takes `r9 = r8`) where the second `bpf_ktime_get_ns()` lies at or below
/// the first and the first lookup otherwise, then unlocks `r9`; and a `tc`
/// program steps `bpf_for(i, 0, 10)` with `j++` until `j == 10` between the
/// lock and the unlock, returning -1 where the lookup answers null.
/// `__failure __msg("inside bpf_spin_lock")`, `__failure __msg("bpf_spin_unlock
/// of different lock") __flag(BPF_F_TEST_STATE_FREQ)`, `__success
/// __msg("29: safe") __failure_unpriv __msg_unpriv("") __log_level(2)
/// __retval(0) __flag(BPF_F_TEST_STATE_FREQ)` and `__success
/// __failure_unpriv __msg_unpriv("") __retval(0)`: the kernel ends the first
/// two loads, and the last two for the unprivileged loader.
const _: () = {
    #[inline(never)]
    fn test11_ld_abs_under_lock(
        packet: &[u8],
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r7 = r0.as_mut_ptr();
        bpf_spin_lock(r7.wrapping_add(4));
        let Some(_r0) = legacy_load::<1>(packet, 0) else {
            return 0;
        };
        bpf_spin_unlock(r7.wrapping_add(4));
        0
    }

    #[inline(never)]
    fn reg_id_for_map_value(
        mark: u32,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r6 = u64::from(mark);
        let _key = key_zero();
        let Some(r0) = first else {
            return 0;
        };
        let mut r7 = r0.as_mut_ptr();
        let Some(r0) = second else {
            return 0;
        };
        let r8 = r0.as_mut_ptr();
        bpf_spin_lock(r7.wrapping_add(4));
        if r6 == 0 {
            r7 = r8;
        }
        bpf_spin_unlock(r7.wrapping_add(4));
        0
    }

    #[inline(never)]
    fn check_ids_similar_id_mappings(
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
        ktime_first: u64,
        ktime_second: u64,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = first else {
            return bounded(0, 0, 1);
        };
        let mut r9 = r0.as_mut_ptr();
        let Some(r0) = second else {
            return bounded(0, 0, 1);
        };
        let r8 = r0.as_mut_ptr();
        let r7 = ktime_first;
        let r6 = ktime_second;
        if r6 > r7 {
            bpf_spin_lock(r9.wrapping_add(4));
        } else {
            bpf_spin_lock(r8.wrapping_add(4));
            r9 = r8;
        }
        bpf_spin_unlock(r9.wrapping_add(4));
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn bpf_loop_inside_locked_region(value: Option<&mut [u8; 8]>) -> u64 {
        let zero: i32 = 0;
        let _ = zero;
        let mut j: i32 = 0;
        let Some(val) = value else {
            return i64::from(-1_i32).cast_unsigned();
        };
        let l = val.as_mut_ptr().wrapping_add(4);
        bpf_spin_lock(l);
        let mut it = MaybeUninit::<[u8; 8]>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, 10);
        loop {
            let i = bpf_iter_num_next(it);
            if i.is_null() {
                break;
            }
            j = j.wrapping_add(1);
            if j == 10 {
                break;
            }
        }
        bpf_iter_num_destroy(it);
        bpf_spin_unlock(l);
        0
    }

    breaks!(
        test11_ld_abs_under_lock,
        reg_id_for_map_value,
        check_ids_similar_id_mappings,
        bpf_loop_inside_locked_region,
        => [LinuxSafe, XDP]
    );
};

/// `progs/res_spin_lock_fail.c:24` to `:181`, `res_spin_lock_arg`,
/// `res_spin_lock_AA`, `res_spin_lock_cond_AA`, `res_spin_lock_mismatch_1`,
/// `res_spin_lock_mismatch_2`, `res_spin_lock_irq_mismatch_1`,
/// `res_spin_lock_irq_mismatch_2`, `res_spin_lock_ooo` and
/// `res_spin_lock_ooo_irq`: past the null check of the lookup of the key 0
/// in `arrmap` (a 4-byte `struct arr_elem` holding `lock`),
/// `bpf_res_spin_lock` on `bpf_core_cast(&elem->lock, struct __sk_buff)`,
/// then on the lock; the lock taken twice, with and without the check of
/// the first answer; the lock of `elem` released through the global
/// `res_lock` and the other way round; `bpf_local_irq_save(&f1)` with a
/// plain lock of `res_lock` released through
/// `bpf_res_spin_unlock_irqrestore`, and the `irqsave` lock released
/// through the plain unlock; and `res_lock` and `elem->lock` taken in that
/// order (plain, and `irqsave` with `f1` and `f2`) and released in the
/// reverse order, the first released where the second fails. `SEC("?tc")`
/// with `__failure` and `__msg("point to map value or allocated object")`,
/// `__msg("AA deadlock detected")` (twice) and `__msg("unlock of different
/// lock")` (four times), and `__success` (twice): the kernel loads the last
/// two programs and ends the other seven.
const _: () = {
    #[inline(never)]
    fn res_spin_lock_arg(
        elem: Option<&mut [u8; 4]>,
        sk_buff_btf_id: u32,
    ) -> u64 {
        let Some(elem) = elem else {
            return 0;
        };
        let lock = elem.as_mut_ptr();
        bpf_res_spin_lock(bpf_rdonly_cast(lock, sk_buff_btf_id).cast_mut());
        bpf_res_spin_lock(lock);
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn res_spin_lock_AA(elem: Option<&mut [u8; 4]>) -> u64 {
        let Some(elem) = elem else {
            return 0;
        };
        let lock = elem.as_mut_ptr();
        bpf_res_spin_lock(lock);
        bpf_res_spin_lock(lock);
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn res_spin_lock_cond_AA(elem: Option<&mut [u8; 4]>) -> u64 {
        let Some(elem) = elem else {
            return 0;
        };
        let lock = elem.as_mut_ptr();
        if bpf_res_spin_lock(lock) != 0 {
            return 0;
        }
        bpf_res_spin_lock(lock);
        0
    }

    #[inline(never)]
    fn res_spin_lock_mismatch_1(
        elem: Option<&mut [u8; 4]>,
        res_lock: &mut [u8; 4],
    ) -> u64 {
        let Some(elem) = elem else {
            return 0;
        };
        if bpf_res_spin_lock(elem.as_mut_ptr()) != 0 {
            return 0;
        }
        bpf_res_spin_unlock(res_lock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn res_spin_lock_mismatch_2(
        elem: Option<&mut [u8; 4]>,
        res_lock: &mut [u8; 4],
    ) -> u64 {
        let Some(elem) = elem else {
            return 0;
        };
        if bpf_res_spin_lock(res_lock.as_mut_ptr()) != 0 {
            return 0;
        }
        bpf_res_spin_unlock(elem.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn res_spin_lock_irq_mismatch_1(
        elem: Option<&mut [u8; 4]>,
        res_lock: &mut [u8; 4],
    ) -> u64 {
        let mut f1 = MaybeUninit::<u64>::uninit();
        if elem.is_none() {
            return 0;
        }
        bpf_local_irq_save(f1.as_mut_ptr());
        if bpf_res_spin_lock(res_lock.as_mut_ptr()) != 0 {
            return 0;
        }
        bpf_res_spin_unlock_irqrestore(res_lock.as_mut_ptr(), f1.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn res_spin_lock_irq_mismatch_2(
        elem: Option<&mut [u8; 4]>,
        res_lock: &mut [u8; 4],
    ) -> u64 {
        let mut f1 = MaybeUninit::<u64>::uninit();
        if elem.is_none() {
            return 0;
        }
        if bpf_res_spin_lock_irqsave(res_lock.as_mut_ptr(), f1.as_mut_ptr())
            != 0
        {
            return 0;
        }
        bpf_res_spin_unlock(res_lock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn res_spin_lock_ooo(
        elem: Option<&mut [u8; 4]>,
        res_lock: &mut [u8; 4],
    ) -> u64 {
        let Some(elem) = elem else {
            return 0;
        };
        if bpf_res_spin_lock(res_lock.as_mut_ptr()) != 0 {
            return 0;
        }
        if bpf_res_spin_lock(elem.as_mut_ptr()) != 0 {
            bpf_res_spin_unlock(res_lock.as_mut_ptr());
            return 0;
        }
        bpf_res_spin_unlock(elem.as_mut_ptr());
        bpf_res_spin_unlock(res_lock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn res_spin_lock_ooo_irq(
        elem: Option<&mut [u8; 4]>,
        res_lock: &mut [u8; 4],
    ) -> u64 {
        let mut f1 = MaybeUninit::<u64>::uninit();
        let mut f2 = MaybeUninit::<u64>::uninit();
        let Some(elem) = elem else {
            return 0;
        };
        if bpf_res_spin_lock_irqsave(res_lock.as_mut_ptr(), f1.as_mut_ptr())
            != 0
        {
            return 0;
        }
        if bpf_res_spin_lock_irqsave(elem.as_mut_ptr(), f2.as_mut_ptr()) != 0 {
            bpf_res_spin_unlock_irqrestore(
                res_lock.as_mut_ptr(),
                f1.as_mut_ptr(),
            );
            return 0;
        }
        bpf_res_spin_unlock_irqrestore(elem.as_mut_ptr(), f2.as_mut_ptr());
        bpf_res_spin_unlock_irqrestore(res_lock.as_mut_ptr(), f1.as_mut_ptr());
        0
    }

    holds!(res_spin_lock_ooo, res_spin_lock_ooo_irq => [LinuxSafe, XDP]);
    breaks!(
        res_spin_lock_arg,
        res_spin_lock_AA,
        res_spin_lock_cond_AA,
        res_spin_lock_mismatch_1,
        res_spin_lock_mismatch_2,
        res_spin_lock_irq_mismatch_1,
        res_spin_lock_irq_mismatch_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/res_spin_lock_fail.c:183` to `:244`, `res_spin_lock_ooo_unlock`,
/// `res_spin_lock_bad_off`, `res_spin_lock_var_off`,
/// `res_spin_lock_no_lock_map` and `res_spin_lock_no_lock_kptr`: the globals
/// `lock1` and `lock2` taken in that order and released `lock1` first;
/// `bpf_res_spin_lock((void *)&elem->lock + 1)`; `bpf_res_spin_lock((void
/// *)&value + val)` on the `.bss` global `long value` read into `val` and
/// bounded to `[0, 40]` by `bpf_assert_range`, past `bpf_throw(0)` where the
/// lookup answers null; `bpf_res_spin_lock((void *)&value + 1)`; and
/// `bpf_res_spin_lock` on an object of `struct { int i; }` from `bpf_obj_new`
/// past its null check. `SEC("?tc") __failure` with
/// `__msg("bpf_res_spin_unlock cannot be out of order")`, `__msg("off 1
/// doesn't point to 'struct bpf_res_spin_lock' that is at 0")`, `__msg("R1
/// doesn't have constant offset. bpf_res_spin_lock has to be at the constant
/// offset")`, `__msg("map 'res_spin.bss' has no valid bpf_res_spin_lock")`
/// and `__msg("local 'kptr' has no valid bpf_res_spin_lock")`: the kernel
/// ends the five loads.
const _: () = {
    #[inline(never)]
    fn res_spin_lock_ooo_unlock(
        lock1: &mut [u8; 4],
        lock2: &mut [u8; 4],
    ) -> u64 {
        if bpf_res_spin_lock(lock1.as_mut_ptr()) != 0 {
            return 0;
        }
        if bpf_res_spin_lock(lock2.as_mut_ptr()) != 0 {
            bpf_res_spin_unlock(lock1.as_mut_ptr());
            return 0;
        }
        bpf_res_spin_unlock(lock1.as_mut_ptr());
        bpf_res_spin_unlock(lock2.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn res_spin_lock_bad_off(elem: Option<&mut [u8; 4]>) -> u64 {
        let Some(elem) = elem else {
            return 0;
        };
        bpf_res_spin_lock(elem.as_mut_ptr().wrapping_add(1));
        0
    }

    #[inline(never)]
    fn res_spin_lock_var_off(
        elem: Option<&mut [u8; 4]>,
        value: &mut [u8; 8],
    ) -> u64 {
        let val = load64(value.as_ptr(), 0);
        if elem.is_none() {
            bpf_throw(0);
        }
        if val.cast_signed() < 0 || val.cast_signed() > 40 {
            bpf_throw(0);
        }
        bpf_res_spin_lock(value.as_mut_ptr().wrapping_add(offset(val)));
        0
    }

    #[inline(never)]
    fn res_spin_lock_no_lock_map(value: &mut [u8; 8]) -> u64 {
        bpf_res_spin_lock(value.as_mut_ptr().wrapping_add(1));
        0
    }

    #[inline(never)]
    fn res_spin_lock_no_lock_kptr(local_type_id: u64) -> u64 {
        let p = bpf_obj_new_impl(local_type_id, ptr::null_mut());
        if p.is_null() {
            return 0;
        }
        bpf_res_spin_lock(p);
        0
    }

    breaks!(
        res_spin_lock_ooo_unlock,
        res_spin_lock_bad_off,
        res_spin_lock_var_off,
        res_spin_lock_no_lock_map,
        res_spin_lock_no_lock_kptr,
        => [LinuxSafe, XDP]
    );
};

/// `progs/irq.c:15` to `:146`, the flag slots of `bpf_local_irq_save`: the
/// global `global_flags` handed to `bpf_local_irq_save` and to
/// `bpf_local_irq_restore`; two or three saves (three saves and two
/// restores) before `exit`, directly and through the local functions
/// `local_irq_save` and `local_irq_restore`; and one or three saves
/// restored in the reverse order through the local functions, the second
/// program a local function `local_irq_balance` of its own. `SEC("?tc")`
/// with `__failure __msg("R1 doesn't point to an irq flag on stack")`
/// (twice), `__failure __msg("BPF_EXIT instruction in main prog cannot be
/// used inside bpf_local_irq_save-ed region")` (seven times) and
/// `__success` (three times): the kernel loads the last three programs and
/// ends the other nine.
const _: () = {
    #[inline(never)]
    fn local_irq_save(flags: *mut u64) {
        bpf_local_irq_save(flags);
    }

    #[inline(never)]
    fn local_irq_restore(flags: *mut u64) {
        bpf_local_irq_restore(flags);
    }

    #[inline(never)]
    fn local_irq_balance() {
        let mut flags = MaybeUninit::<u64>::uninit();
        local_irq_save(flags.as_mut_ptr());
        local_irq_restore(flags.as_mut_ptr());
    }

    #[inline(never)]
    fn irq_save_bad_arg(global_flags: &mut u64) -> u64 {
        bpf_local_irq_save(ptr::from_mut(global_flags));
        0
    }

    #[inline(never)]
    fn irq_restore_bad_arg(global_flags: &mut u64) -> u64 {
        bpf_local_irq_restore(ptr::from_mut(global_flags));
        0
    }

    #[inline(never)]
    fn irq_restore_missing_2() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags1.as_mut_ptr());
        bpf_local_irq_save(flags2.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_missing_3() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        let mut flags3 = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags1.as_mut_ptr());
        bpf_local_irq_save(flags2.as_mut_ptr());
        bpf_local_irq_save(flags3.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_missing_3_minus_2() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        let mut flags3 = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags1.as_mut_ptr());
        bpf_local_irq_save(flags2.as_mut_ptr());
        bpf_local_irq_save(flags3.as_mut_ptr());
        bpf_local_irq_restore(flags3.as_mut_ptr());
        bpf_local_irq_restore(flags2.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_missing_1_subprog() -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        local_irq_save(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_missing_2_subprog() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        local_irq_save(flags1.as_mut_ptr());
        local_irq_save(flags2.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_missing_3_subprog() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        let mut flags3 = MaybeUninit::<u64>::uninit();
        local_irq_save(flags1.as_mut_ptr());
        local_irq_save(flags2.as_mut_ptr());
        local_irq_save(flags3.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_missing_3_minus_2_subprog() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        let mut flags3 = MaybeUninit::<u64>::uninit();
        local_irq_save(flags1.as_mut_ptr());
        local_irq_save(flags2.as_mut_ptr());
        local_irq_save(flags3.as_mut_ptr());
        local_irq_restore(flags3.as_mut_ptr());
        local_irq_restore(flags2.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_balance() -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        local_irq_save(flags.as_mut_ptr());
        local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_balance_n() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        let mut flags3 = MaybeUninit::<u64>::uninit();
        local_irq_save(flags1.as_mut_ptr());
        local_irq_save(flags2.as_mut_ptr());
        local_irq_save(flags3.as_mut_ptr());
        local_irq_restore(flags3.as_mut_ptr());
        local_irq_restore(flags2.as_mut_ptr());
        local_irq_restore(flags1.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_balance_subprog() -> u64 {
        local_irq_balance();
        0
    }

    holds!(irq_balance, irq_balance_n, irq_balance_subprog => [LinuxSafe, XDP]);
    breaks!(
        irq_save_bad_arg,
        irq_restore_bad_arg,
        irq_restore_missing_2,
        irq_restore_missing_3,
        irq_restore_missing_3_minus_2,
        irq_restore_missing_1_subprog,
        irq_restore_missing_2_subprog,
        irq_restore_missing_3_subprog,
        irq_restore_missing_3_minus_2_subprog,
        => [LinuxSafe, XDP]
    );
};

/// `progs/irq.c:148` to `:330`, the order and the slots of the saves:
/// `bpf_copy_from_user` and the kfunc `bpf_copy_from_user_str` between a
/// save and its restore in an `fentry.s` program; a save around a call of
/// the global `global_local_irq_balance`, whose local function saves and
/// restores three slots; two or three saves restored out of order, directly
/// and past the local function `local_irq_save_3`, or in order past it; a
/// restore of a slot holding `0xfaceb00c`; two saves of one slot; a restore
/// and a save over a `bpf_iter_num` slot; and a restore of a slot
/// overwritten with `0xdeadbeef`, or with `0xff` in its second byte, past
/// its save. `__failure __msg("sleepable helper bpf_copy_from_user#")`,
/// `__failure __msg("kernel func bpf_copy_from_user_str is sleepable within
/// IRQ-disabled region")`, `__success`, `__failure __msg("cannot restore irq
/// state out of order")` (twice), `__success`, the same failure (twice),
/// `__failure __msg("expected an initialized")`, `__failure
/// __msg("expected uninitialized")`, `__failure __msg("expected an
/// initialized")`, `__failure __msg("Unreleased reference id=1")` and
/// `__failure __msg("expected an initialized")` (twice): the kernel loads
/// the third and the sixth program and ends the other twelve.
const _: () = {
    #[inline(never)]
    fn local_irq_save(flags: *mut u64) {
        bpf_local_irq_save(flags);
    }

    #[inline(never)]
    fn local_irq_restore(flags: *mut u64) {
        bpf_local_irq_restore(flags);
    }

    #[inline(never)]
    fn local_irq_balance_n() {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        let mut flags3 = MaybeUninit::<u64>::uninit();
        local_irq_save(flags1.as_mut_ptr());
        local_irq_save(flags2.as_mut_ptr());
        local_irq_save(flags3.as_mut_ptr());
        local_irq_restore(flags3.as_mut_ptr());
        local_irq_restore(flags2.as_mut_ptr());
        local_irq_restore(flags1.as_mut_ptr());
    }

    #[inline(never)]
    fn local_irq_save_3(flags1: *mut u64, flags2: *mut u64, flags3: *mut u64) {
        local_irq_save(flags1);
        local_irq_save(flags2);
        local_irq_save(flags3);
    }

    #[inline(never)]
    fn irq_sleepable_helper() -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        let mut data = MaybeUninit::<u32>::uninit();
        local_irq_save(flags.as_mut_ptr());
        bpf_copy_from_user(data.as_mut_ptr().cast(), 4, ptr::null());
        local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_sleepable_kfunc() -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        let mut data = MaybeUninit::<u32>::uninit();
        local_irq_save(flags.as_mut_ptr());
        bpf_copy_from_user_str(data.as_mut_ptr().cast(), 4, ptr::null(), 0);
        local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn global_local_irq_balance() -> i32 {
        local_irq_balance_n();
        0
    }

    #[inline(never)]
    fn irq_global_subprog() -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags.as_mut_ptr());
        global_local_irq_balance();
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_ooo() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags1.as_mut_ptr());
        bpf_local_irq_save(flags2.as_mut_ptr());
        bpf_local_irq_restore(flags1.as_mut_ptr());
        bpf_local_irq_restore(flags2.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_ooo_3() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        let mut flags3 = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags1.as_mut_ptr());
        bpf_local_irq_save(flags2.as_mut_ptr());
        bpf_local_irq_restore(flags2.as_mut_ptr());
        bpf_local_irq_save(flags3.as_mut_ptr());
        bpf_local_irq_restore(flags1.as_mut_ptr());
        bpf_local_irq_restore(flags3.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_3_subprog() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        let mut flags3 = MaybeUninit::<u64>::uninit();
        local_irq_save_3(
            flags1.as_mut_ptr(),
            flags2.as_mut_ptr(),
            flags3.as_mut_ptr(),
        );
        bpf_local_irq_restore(flags3.as_mut_ptr());
        bpf_local_irq_restore(flags2.as_mut_ptr());
        bpf_local_irq_restore(flags1.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_4_subprog() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        let mut flags3 = MaybeUninit::<u64>::uninit();
        let mut flags4 = MaybeUninit::<u64>::uninit();
        local_irq_save_3(
            flags1.as_mut_ptr(),
            flags2.as_mut_ptr(),
            flags3.as_mut_ptr(),
        );
        bpf_local_irq_restore(flags3.as_mut_ptr());
        bpf_local_irq_save(flags4.as_mut_ptr());
        bpf_local_irq_restore(flags4.as_mut_ptr());
        bpf_local_irq_restore(flags1.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_ooo_3_subprog() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        let mut flags3 = MaybeUninit::<u64>::uninit();
        local_irq_save_3(
            flags1.as_mut_ptr(),
            flags2.as_mut_ptr(),
            flags3.as_mut_ptr(),
        );
        bpf_local_irq_restore(flags3.as_mut_ptr());
        bpf_local_irq_restore(flags2.as_mut_ptr());
        bpf_local_irq_save(flags3.as_mut_ptr());
        bpf_local_irq_restore(flags1.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_invalid() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags: u64 = 0xfaceb00c;
        bpf_local_irq_save(flags1.as_mut_ptr());
        bpf_local_irq_restore(ptr::from_mut(&mut flags));
        0
    }

    #[inline(never)]
    fn irq_save_invalid() -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags1.as_mut_ptr());
        bpf_local_irq_save(flags1.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_iter() -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        bpf_iter_num_new(it.as_mut_ptr().cast(), 0, 42);
        bpf_local_irq_restore(it.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_save_iter() -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        bpf_iter_num_new(it.as_mut_ptr().cast(), 0, 42);
        bpf_local_irq_save(it.as_mut_ptr());
        bpf_local_irq_restore(it.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_flag_overwrite() -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags.as_mut_ptr());
        flags.write(0xdeadbeef);
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_flag_overwrite_partial() -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags.as_mut_ptr());
        store8(flags.as_mut_ptr().cast(), 1, 0xff);
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    holds!(irq_global_subprog, irq_restore_3_subprog => [LinuxSafe, XDP]);
    breaks!(
        irq_sleepable_helper,
        irq_sleepable_kfunc,
        irq_restore_ooo,
        irq_restore_ooo_3,
        irq_restore_4_subprog,
        irq_restore_ooo_3_subprog,
        irq_restore_invalid,
        irq_save_invalid,
        irq_restore_iter,
        irq_save_iter,
        irq_flag_overwrite,
        irq_flag_overwrite_partial,
        => [LinuxSafe, XDP]
    );
};

/// `progs/irq.c:466` to `:564`, `irq_ooo_refs_array`, the `syscall`
/// programs around global functions, `irq_ooo_lock_cond_inv` and
/// `irq_wrong_kfunc_class_1` to `_2`: saves into `flags[0]`, `flags[1]` and
/// `flags[2]` around `bpf_obj_new` (dropped past them), a save and restore
/// of `flags[3]`, then restores of `flags[1]`, `flags[2]` and `flags[0]`; a
/// save around a call of the global `global_subprog(0)` (`bpf_printk("%p",
/// &i)` where `i` stands non-zero), of `global_sleepable_helper_subprog(0)`
/// (`bpf_copy_from_user` where `i` stands non-zero) and of
/// `global_subprog_calling_sleepable_global(0)`, which calls
/// `global_sleepable_kfunc_subprog` (`bpf_copy_from_user_str`) where `i`
/// stands at 0; the `irqsave` locks of the globals `lockA` and `lockB`
/// released with their flag slots swapped; and `bpf_local_irq_restore`
/// inside an `irqsave` lock, on its own slot or on the slot of an outer
/// save. `SEC("?tc") __failure __msg("cannot restore irq state out of
/// order")`, `SEC("?syscall")` with `__success` and `__failure
/// __msg("sleepable global function")` (twice), `__failure __msg("cannot
/// restore irq state out of order")` and `__failure __msg("function calls
/// are not allowed")` (twice): the kernel loads the second program and
/// ends the other six.
const _: () = {
    static FMT: [u8; 3] = *b"%p\0";

    #[inline(never)]
    fn global_subprog(i: i32) -> i32 {
        if i != 0 {
            bpf_trace_printk(FMT.as_ptr(), 3);
        }
        i
    }

    #[inline(never)]
    fn global_sleepable_helper_subprog(mut i: i32) -> i32 {
        if i != 0 {
            bpf_copy_from_user(ptr::from_mut(&mut i).cast(), 4, ptr::null());
        }
        i
    }

    #[inline(never)]
    fn global_sleepable_kfunc_subprog(mut i: i32) -> i32 {
        if i != 0 {
            bpf_copy_from_user_str(
                ptr::from_mut(&mut i).cast(),
                4,
                ptr::null(),
                0,
            );
        }
        global_subprog(i);
        i
    }

    #[inline(never)]
    fn global_subprog_calling_sleepable_global(i: i32) -> i32 {
        if i == 0 {
            global_sleepable_kfunc_subprog(i);
        }
        i
    }

    #[inline(never)]
    fn irq_ooo_refs_array(local_type_id: u64) -> u64 {
        let mut flags = MaybeUninit::<[u64; 4]>::uninit();
        let flags = flags.as_mut_ptr().cast::<u64>();
        bpf_local_irq_save(flags);
        let p = bpf_obj_new_impl(local_type_id, ptr::null_mut());
        if p.is_null() {
            bpf_local_irq_restore(flags);
            return 0;
        }
        bpf_local_irq_save(flags.wrapping_add(1));
        bpf_local_irq_save(flags.wrapping_add(2));
        bpf_obj_drop_impl(p, ptr::null_mut());
        bpf_local_irq_save(flags.wrapping_add(3));
        bpf_local_irq_restore(flags.wrapping_add(3));
        bpf_local_irq_restore(flags.wrapping_add(1));
        bpf_local_irq_restore(flags.wrapping_add(2));
        bpf_local_irq_restore(flags);
        0
    }

    #[inline(never)]
    fn irq_non_sleepable_global_subprog() -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags.as_mut_ptr());
        global_subprog(0);
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_sleepable_helper_global_subprog() -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags.as_mut_ptr());
        global_sleepable_helper_subprog(0);
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_sleepable_global_subprog_indirect() -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags.as_mut_ptr());
        global_subprog_calling_sleepable_global(0);
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn irq_ooo_lock_cond_inv(lockA: &mut [u8; 4], lockB: &mut [u8; 4]) -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        if bpf_res_spin_lock_irqsave(lockA.as_mut_ptr(), flags1.as_mut_ptr())
            != 0
        {
            return 0;
        }
        if bpf_res_spin_lock_irqsave(lockB.as_mut_ptr(), flags2.as_mut_ptr())
            != 0
        {
            bpf_res_spin_unlock_irqrestore(
                lockA.as_mut_ptr(),
                flags1.as_mut_ptr(),
            );
            return 0;
        }
        bpf_res_spin_unlock_irqrestore(lockB.as_mut_ptr(), flags1.as_mut_ptr());
        bpf_res_spin_unlock_irqrestore(lockA.as_mut_ptr(), flags2.as_mut_ptr());
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn irq_wrong_kfunc_class_1(lockA: &mut [u8; 4]) -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        if bpf_res_spin_lock_irqsave(lockA.as_mut_ptr(), flags1.as_mut_ptr())
            != 0
        {
            return 0;
        }
        bpf_local_irq_restore(flags1.as_mut_ptr());
        bpf_res_spin_unlock_irqrestore(lockA.as_mut_ptr(), flags1.as_mut_ptr());
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn irq_wrong_kfunc_class_2(lockA: &mut [u8; 4]) -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags1.as_mut_ptr());
        if bpf_res_spin_lock_irqsave(lockA.as_mut_ptr(), flags2.as_mut_ptr())
            != 0
        {
            return 0;
        }
        bpf_local_irq_restore(flags2.as_mut_ptr());
        bpf_res_spin_unlock_irqrestore(lockA.as_mut_ptr(), flags1.as_mut_ptr());
        0
    }

    holds!(irq_non_sleepable_global_subprog => [LinuxSafe, XDP]);
    breaks!(
        irq_ooo_refs_array,
        irq_sleepable_helper_global_subprog,
        irq_sleepable_global_subprog_indirect,
        irq_ooo_lock_cond_inv,
        irq_wrong_kfunc_class_1,
        irq_wrong_kfunc_class_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/preempt_lock.c:9` to `:107`, the regions of `bpf_preempt_disable`:
/// one, two or three disables (three disables and two enables) before
/// `exit`, directly and through the local functions `preempt_disable` and
/// `preempt_enable` (two disables and one enable); `bpf_guard_preempt()`,
/// a disable the end of the scope enables again; and a local function that
/// disables and enables through the other two. `SEC("?tc")` with `__failure
/// __msg("BPF_EXIT instruction in main prog cannot be used inside
/// bpf_preempt_disable-ed region")` (seven times) and `__success` (twice):
/// the kernel loads the last two programs and ends the other seven.
const _: () = {
    #[inline(never)]
    fn preempt_disable() {
        bpf_preempt_disable();
    }

    #[inline(never)]
    fn preempt_enable() {
        bpf_preempt_enable();
    }

    #[inline(never)]
    fn preempt_balance_subprog() {
        preempt_disable();
        preempt_enable();
    }

    #[inline(never)]
    fn preempt_lock_missing_1() -> u64 {
        bpf_preempt_disable();
        0
    }

    #[inline(never)]
    fn preempt_lock_missing_2() -> u64 {
        bpf_preempt_disable();
        bpf_preempt_disable();
        0
    }

    #[inline(never)]
    fn preempt_lock_missing_3() -> u64 {
        bpf_preempt_disable();
        bpf_preempt_disable();
        bpf_preempt_disable();
        0
    }

    #[inline(never)]
    fn preempt_lock_missing_3_minus_2() -> u64 {
        bpf_preempt_disable();
        bpf_preempt_disable();
        bpf_preempt_disable();
        bpf_preempt_enable();
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_lock_missing_1_subprog() -> u64 {
        preempt_disable();
        0
    }

    #[inline(never)]
    fn preempt_lock_missing_2_subprog() -> u64 {
        preempt_disable();
        preempt_disable();
        0
    }

    #[inline(never)]
    fn preempt_lock_missing_2_minus_1_subprog() -> u64 {
        preempt_disable();
        preempt_disable();
        preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_balance() -> u64 {
        bpf_preempt_disable();
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_balance_subprog_test() -> u64 {
        preempt_balance_subprog();
        0
    }

    holds!(preempt_balance, preempt_balance_subprog_test => [LinuxSafe, XDP]);
    breaks!(
        preempt_lock_missing_1,
        preempt_lock_missing_2,
        preempt_lock_missing_3,
        preempt_lock_missing_3_minus_2,
        preempt_lock_missing_1_subprog,
        preempt_lock_missing_2_subprog,
        preempt_lock_missing_2_minus_1_subprog,
        => [LinuxSafe, XDP]
    );
};

/// `progs/preempt_lock.c:109` to `:263`, the sleepable calls: in an
/// `fentry.s` program `bpf_copy_from_user(&data, 4, NULL)` and the kfunc
/// `bpf_copy_from_user_str(&data, 4, NULL, 0)` inside a disabled region; in
/// a `uprobe.s` program `bpf_get_stack(ctx, &stack, 32, BPF_F_USER_STACK |
/// BPF_F_USER_BUILD_ID)` and `bpf_get_task_stack(bpf_get_current_task_btf(),
/// &stack, 32, ...)` into a 32-byte `struct bpf_stack_build_id`, inside a
/// disabled region and outside one; a call of the global
/// `preempt_global_subprog`, which disables and enables, inside a disabled
/// region; and in a `syscall` program a call of a global function that
/// reaches a sleepable call (`global_sleepable_helper_subprog`,
/// `global_sleepable_kfunc_subprog`, `global_subprog_calling_sleepable_global`)
/// where `ctx->mark` (offset 8) stands non-zero, inside a disabled region.
/// `__failure __msg("sleepable helper bpf_copy_from_user#")`, `__failure
/// __msg("sleepable helper bpf_get_stack#")`, `__failure __msg("sleepable
/// helper bpf_get_task_stack#")`, `__success` (twice), `__failure
/// __msg("kernel func bpf_copy_from_user_str is sleepable within
/// non-preemptible region")`, `__success` and `__failure __msg("sleepable
/// global function")` (three times): the kernel loads the fourth, the fifth
/// and the seventh program and ends the other seven.
const _: () = {
    static FMT: [u8; 3] = *b"%p\0";

    #[inline(never)]
    fn preempt_disable() {
        bpf_preempt_disable();
    }

    #[inline(never)]
    fn preempt_enable() {
        bpf_preempt_enable();
    }

    #[inline(never)]
    fn preempt_balance_subprog() {
        preempt_disable();
        preempt_enable();
    }

    #[inline(never)]
    fn preempt_global_subprog() -> i32 {
        preempt_balance_subprog();
        0
    }

    #[inline(never)]
    fn global_subprog(i: i32) -> i32 {
        if i != 0 {
            bpf_trace_printk(FMT.as_ptr(), 3);
        }
        i
    }

    #[inline(never)]
    fn global_sleepable_helper_subprog(mut i: i32) -> i32 {
        if i != 0 {
            bpf_copy_from_user(ptr::from_mut(&mut i).cast(), 4, ptr::null());
        }
        i
    }

    #[inline(never)]
    fn global_sleepable_kfunc_subprog(mut i: i32) -> i32 {
        if i != 0 {
            bpf_copy_from_user_str(
                ptr::from_mut(&mut i).cast(),
                4,
                ptr::null(),
                0,
            );
        }
        global_subprog(i);
        i
    }

    #[inline(never)]
    fn global_subprog_calling_sleepable_global(i: i32) -> i32 {
        if i == 0 {
            global_sleepable_kfunc_subprog(i);
        }
        i
    }

    #[inline(never)]
    fn preempt_sleepable_helper() -> u64 {
        let mut data = MaybeUninit::<u32>::uninit();
        bpf_preempt_disable();
        bpf_copy_from_user(data.as_mut_ptr().cast(), 4, ptr::null());
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_sleepable_get_stack(context: *const u8) -> u64 {
        let mut stack = MaybeUninit::<[u8; 32]>::uninit();
        bpf_preempt_disable();
        bpf_get_stack(
            context,
            stack.as_mut_ptr().cast(),
            32,
            (1 << 8) | (1 << 11),
        );
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_sleepable_get_task_stack() -> u64 {
        let mut stack = MaybeUninit::<[u8; 32]>::uninit();
        let task = bpf_get_current_task_btf();
        bpf_preempt_disable();
        bpf_get_task_stack(
            ptr::from_ref(task).cast(),
            stack.as_mut_ptr().cast(),
            32,
            (1 << 8) | (1 << 11),
        );
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn sleepable_get_stack(context: *const u8) -> u64 {
        let mut stack = MaybeUninit::<[u8; 32]>::uninit();
        bpf_get_stack(
            context,
            stack.as_mut_ptr().cast(),
            32,
            (1 << 8) | (1 << 11),
        );
        0
    }

    #[inline(never)]
    fn sleepable_get_task_stack() -> u64 {
        let mut stack = MaybeUninit::<[u8; 32]>::uninit();
        let task = bpf_get_current_task_btf();
        bpf_get_task_stack(
            ptr::from_ref(task).cast(),
            stack.as_mut_ptr().cast(),
            32,
            (1 << 8) | (1 << 11),
        );
        0
    }

    #[inline(never)]
    fn preempt_sleepable_kfunc() -> u64 {
        let mut data = MaybeUninit::<u32>::uninit();
        bpf_preempt_disable();
        bpf_copy_from_user_str(data.as_mut_ptr().cast(), 4, ptr::null(), 0);
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_global_subprog_test() -> u64 {
        preempt_disable();
        preempt_global_subprog();
        preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_global_sleepable_helper_subprog(context: &[u8; 65535]) -> u64 {
        preempt_disable();
        let mark = load32(context.as_ptr(), 8);
        if mark != 0 {
            global_sleepable_helper_subprog(low32(mark).cast_signed());
        }
        preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_global_sleepable_kfunc_subprog(context: &[u8; 65535]) -> u64 {
        preempt_disable();
        let mark = load32(context.as_ptr(), 8);
        if mark != 0 {
            global_sleepable_kfunc_subprog(low32(mark).cast_signed());
        }
        preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_global_sleepable_subprog_indirect(context: &[u8; 65535]) -> u64 {
        preempt_disable();
        let mark = load32(context.as_ptr(), 8);
        if mark != 0 {
            global_subprog_calling_sleepable_global(low32(mark).cast_signed());
        }
        preempt_enable();
        0
    }

    holds!(
        sleepable_get_stack,
        sleepable_get_task_stack,
        preempt_global_subprog_test,
        => [LinuxSafe, XDP]
    );
    breaks!(
        preempt_sleepable_helper,
        preempt_sleepable_get_stack,
        preempt_sleepable_get_task_stack,
        preempt_sleepable_kfunc,
        preempt_global_sleepable_helper_subprog,
        preempt_global_sleepable_kfunc_subprog,
        preempt_global_sleepable_subprog_indirect,
        => [LinuxSafe, XDP]
    );
};
