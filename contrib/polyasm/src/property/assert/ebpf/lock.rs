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
//! - `progs/test_spin_lock_fail.c`, with the verdicts and log lines of the
//!   `spin_lock_fail_tests` table of `prog_tests/spin_lock.c`:
//!   `lock_id_kptr_preserve`, `lock_id_global_zero`, `lock_id_mapval_preserve`,
//!   `lock_id_innermapval_preserve`, the 17 `lock_id_mismatch_*` programs
//!   (`kptr_kptr` to `innermapval_mapval`), `lock_global_subprog_call1`,
//!   `lock_global_subprog_call2`, `lock_global_sleepable_helper_subprog`,
//!   `lock_global_sleepable_kfunc_subprog`,
//!   `lock_global_sleepable_subprog_indirect`, `callback_value_lock_identity`,
//!   `callback_inner_map_value_lock_identity`.
//! - `progs/test_spin_lock.c`, with the verdict `prog_tests/spin_lock.c` states
//!   on `test_spin_lock__open_and_load`: `bpf_spin_lock_test`,
//!   `lock_static_subprog_call`, `lock_static_subprog_lock`,
//!   `lock_static_subprog_unlock`.
//! - `progs/res_spin_lock.c`, with the verdict `prog_tests/res_spin_lock.c`
//!   states on `res_spin_lock__open_and_load`: `res_spin_lock_test`,
//!   `res_spin_lock_test_AB`, `res_spin_lock_test_BA`,
//!   `res_spin_lock_test_held_lock_max`.
//! - `progs/test_map_lock.c`, with the verdict `prog_tests/map_lock.c` states
//!   on `bpf_prog_test_load`: `bpf_map_lock_test`.
//! - `progs/lru_lock_nmi.c`, with the verdict `prog_tests/lru_lock_nmi.c`
//!   states on `lru_lock_nmi__load`: `oncpu`.
//! - `progs/rcu_read_lock.c`, with the verdicts of
//!   `prog_tests/rcu_read_lock.c`: the subtest `success` (`get_cgroup_id`,
//!   `task_succ`, `two_regions`, `non_sleepable_1`, `non_sleepable_2`,
//!   `nested_rcu_region`, `task_trusted_non_rcuptr`, `rcu_read_lock_subprog`,
//!   `rcu_read_lock_global_subprog`, `rcu_read_lock_subprog_lock`,
//!   `rcu_read_lock_subprog_unlock`, `non_own_ref_untrusted_ld`,
//!   `rcu_untrusted_union_ld`), the subtest `rcuptr_acquire` (`task_acquire`),
//!   the table `inproper_region_tests` (`miss_lock`, `no_lock`, `miss_unlock`,
//!   `non_sleepable_rcu_mismatch`, `inproper_sleepable_helper`,
//!   `inproper_sleepable_kfunc`, `nested_rcu_region_unbalanced_1`,
//!   `nested_rcu_region_unbalanced_2`, `rcu_read_lock_global_subprog_lock`,
//!   `rcu_read_lock_global_subprog_unlock`,
//!   `rcu_read_lock_sleepable_helper_global_subprog`,
//!   `rcu_read_lock_sleepable_kfunc_global_subprog`,
//!   `rcu_read_lock_sleepable_global_subprog_indirect`) and the table
//!   `rcuptr_misuse_tests` (`task_untrusted_rcuptr`, `cross_rcu_region`).
//!
//! The value of `map_spin_lock` reads as [`Val`], the `struct val` of its
//! value BTF (`cnt` 0, the [`BpfSpinLock`] `l` 4), and a `struct
//! bpf_res_spin_lock` global of a `.data.*` section as a `&mut [u8; 4]`
//! argument under its own name. An `unsigned long` flag slot of the frame reads
//! as a `MaybeUninit<u64>` local, handed through `as_mut_ptr`.

use core::{
    mem::MaybeUninit,
    ptr,
    sync::atomic::{AtomicI32, Ordering::SeqCst},
};

use super::*;

/// `struct val` of `progs/verifier_spin_lock.c:8` (8 bytes): `cnt` 0 and the
/// lock `l` 4, the value BTF of `map_spin_lock` (`__type(value, struct
/// val)`), which every `map_spin_lock` program takes as the value of its
/// lookup.
#[repr(C)]
struct Val {
    cnt: i32,
    l: BpfSpinLock,
}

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
///
/// The unprivileged loader reads as `spin_lock_test1_success_unprivileged`,
/// `lock_test2_direct_ld_st_unprivileged`,
/// `lock_test3_direct_ld_st_unprivileged` and
/// `lock_test4_direct_ld_st_unprivileged`: the kernel ends the loads for it.
const _: () = {
    #[inline(never)]
    fn spin_lock_test1_success(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = load32(r6, 0);
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn spin_lock_test1_success_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        unprivileged();
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = load32(r6, 0);
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lock_test2_direct_ld_st(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = ended();
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lock_test2_direct_ld_st_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        unprivileged();
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = ended();
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lock_test3_direct_ld_st(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = ended();
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lock_test3_direct_ld_st_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        unprivileged();
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = ended();
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lock_test4_direct_ld_st(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = ended();
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lock_test4_direct_ld_st_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        unprivileged();
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = ended();
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    pending!(spin_lock_test1_success => [LinuxSafe, XDP]);
    breaks!(
        spin_lock_test1_success_unprivileged,
        lock_test2_direct_ld_st,
        lock_test2_direct_ld_st_unprivileged,
        lock_test3_direct_ld_st,
        lock_test3_direct_ld_st_unprivileged,
        lock_test4_direct_ld_st,
        lock_test4_direct_ld_st_unprivileged,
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
///
/// The unprivileged loader reads as `call_within_a_locked_region_unprivileged`,
/// `spin_lock_test6_missing_unlock_unprivileged`,
/// `lock_test7_unlock_without_lock_unprivileged`,
/// `spin_lock_test8_double_lock_unprivileged`,
/// `spin_lock_test9_different_lock_unprivileged` and
/// `lock_in_subprog_without_unlock_unprivileged`: the kernel ends the loads for
/// it.
const _: () = {
    #[inline(never)]
    fn call_within_a_locked_region(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        let _r0 = bpf_get_prandom_u32();
        let r1 = r6.wrapping_add(4);
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn call_within_a_locked_region_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        unprivileged();
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        let _r0 = bpf_get_prandom_u32();
        let r1 = r6.wrapping_add(4);
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn spin_lock_test6_missing_unlock(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let r0 = load32(r6, 0);
        if r0 == 0 {
            bpf_spin_unlock(r1);
        }
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn spin_lock_test6_missing_unlock_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        unprivileged();
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let r0 = load32(r6, 0);
        if r0 == 0 {
            bpf_spin_unlock(r1);
        }
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn lock_test7_unlock_without_lock(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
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
    fn lock_test7_unlock_without_lock_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        unprivileged();
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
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
    fn spin_lock_test8_double_lock(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = load32(r6, 0);
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn spin_lock_test8_double_lock_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        unprivileged();
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        bpf_spin_lock(r6.wrapping_add(4));
        let r1 = r6.wrapping_add(4);
        let _r0 = load32(r6, 0);
        bpf_spin_unlock(r1);
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn spin_lock_test9_different_lock(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        first: Option<&mut Val>,
        second: Option<&mut Val>,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = first else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        let Some(r0) = second else {
            return 0;
        };
        let r7 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r6.wrapping_add(4));
        bpf_spin_unlock(r7.wrapping_add(4));
        bounded(0, 0, 1)
    }

    #[inline(never)]
    fn spin_lock_test9_different_lock_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        first: Option<&mut Val>,
        second: Option<&mut Val>,
    ) -> u64 {
        unprivileged();
        let _key = key_zero();
        let Some(r0) = first else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        let Some(r0) = second else {
            return 0;
        };
        let r7 = ptr::from_mut(r0).cast::<u8>();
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
    fn lock_in_subprog_without_unlock(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        lock_in_subprog_without_unlock__1(r6.wrapping_add(4));
        bpf_spin_unlock(r6.wrapping_add(4));
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn lock_in_subprog_without_unlock_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value: Option<&mut Val>,
    ) -> u64 {
        unprivileged();
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r6 = ptr::from_mut(r0).cast::<u8>();
        lock_in_subprog_without_unlock__1(r6.wrapping_add(4));
        bpf_spin_unlock(r6.wrapping_add(4));
        bounded(1, 0, 1)
    }

    pending!(lock_in_subprog_without_unlock => [LinuxSafe, XDP]);
    breaks!(
        call_within_a_locked_region,
        call_within_a_locked_region_unprivileged,
        spin_lock_test6_missing_unlock,
        spin_lock_test6_missing_unlock_unprivileged,
        lock_test7_unlock_without_lock,
        lock_test7_unlock_without_lock_unprivileged,
        spin_lock_test8_double_lock,
        spin_lock_test8_double_lock_unprivileged,
        spin_lock_test9_different_lock,
        spin_lock_test9_different_lock_unprivileged,
        lock_in_subprog_without_unlock_unprivileged,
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
///
/// The unprivileged loader reads as
/// `check_ids_similar_id_mappings_unprivileged` and
/// `bpf_loop_inside_locked_region_unprivileged`: the kernel ends both loads for
/// it.
const _: () = {
    #[inline(never)]
    fn test11_ld_abs_under_lock(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
        value: Option<&mut Val>,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = value else {
            return 0;
        };
        let r7 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r7.wrapping_add(4));
        let Some(_r0) = legacy_load::<1>(packet, 0) else {
            return 0;
        };
        bpf_spin_unlock(r7.wrapping_add(4));
        0
    }

    #[inline(never)]
    fn reg_id_for_map_value(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        mark: u32,
        first: Option<&mut Val>,
        second: Option<&mut Val>,
    ) -> u64 {
        let r6 = u64::from(mark);
        let _key = key_zero();
        let Some(r0) = first else {
            return 0;
        };
        let mut r7 = ptr::from_mut(r0).cast::<u8>();
        let Some(r0) = second else {
            return 0;
        };
        let r8 = ptr::from_mut(r0).cast::<u8>();
        bpf_spin_lock(r7.wrapping_add(4));
        if r6 == 0 {
            r7 = r8;
        }
        bpf_spin_unlock(r7.wrapping_add(4));
        0
    }

    #[inline(never)]
    fn check_ids_similar_id_mappings(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        first: Option<&mut Val>,
        second: Option<&mut Val>,
        ktime_first: u64,
        ktime_second: u64,
    ) -> u64 {
        let _key = key_zero();
        let Some(r0) = first else {
            return bounded(0, 0, 1);
        };
        let mut r9 = ptr::from_mut(r0).cast::<u8>();
        let Some(r0) = second else {
            return bounded(0, 0, 1);
        };
        let r8 = ptr::from_mut(r0).cast::<u8>();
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
    fn check_ids_similar_id_mappings_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        first: Option<&mut Val>,
        second: Option<&mut Val>,
        ktime_first: u64,
        ktime_second: u64,
    ) -> u64 {
        unprivileged();
        let _key = key_zero();
        let Some(r0) = first else {
            return bounded(0, 0, 1);
        };
        let mut r9 = ptr::from_mut(r0).cast::<u8>();
        let Some(r0) = second else {
            return bounded(0, 0, 1);
        };
        let r8 = ptr::from_mut(r0).cast::<u8>();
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
    fn bpf_loop_inside_locked_region(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut Val>,
    ) -> u64 {
        let zero: i32 = 0;
        let _ = zero;
        let mut j: i32 = 0;
        let Some(val) = value else {
            return i64::from(-1_i32).cast_unsigned();
        };
        let l = ptr::from_mut(val).cast::<u8>().wrapping_add(4);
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

    #[inline(never)]
    fn bpf_loop_inside_locked_region_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut Val>,
    ) -> u64 {
        unprivileged();
        let zero: i32 = 0;
        let _ = zero;
        let mut j: i32 = 0;
        let Some(val) = value else {
            return i64::from(-1_i32).cast_unsigned();
        };
        let l = ptr::from_mut(val).cast::<u8>().wrapping_add(4);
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

    pending!(
        check_ids_similar_id_mappings,
        bpf_loop_inside_locked_region,
        => [LinuxSafe, XDP]
    );
    breaks!(
        test11_ld_abs_under_lock,
        reg_id_for_map_value,
        check_ids_similar_id_mappings_unprivileged,
        bpf_loop_inside_locked_region_unprivileged,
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
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        elem: Option<&mut [u8; 4]>,
        sk_buff_btf_id: u32,
    ) -> u64 {
        let Some(elem) = elem else {
            return 0;
        };
        let lock = elem.as_mut_ptr();
        bpf_res_spin_lock(
            bpf_rdonly_cast(lock, u64::from(sk_buff_btf_id)).cast_mut(),
        );
        bpf_res_spin_lock(lock);
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn res_spin_lock_AA(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        elem: Option<&mut [u8; 4]>,
    ) -> u64 {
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
    fn res_spin_lock_cond_AA(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        elem: Option<&mut [u8; 4]>,
    ) -> u64 {
        let Some(elem) = elem else {
            return 0;
        };
        let lock = elem.as_mut_ptr();
        if low32(bpf_res_spin_lock(lock)).cast_signed() != 0 {
            return 0;
        }
        bpf_res_spin_lock(lock);
        0
    }

    #[inline(never)]
    fn res_spin_lock_mismatch_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        elem: Option<&mut [u8; 4]>,
        res_lock: &mut [u8; 4],
    ) -> u64 {
        let Some(elem) = elem else {
            return 0;
        };
        if low32(bpf_res_spin_lock(elem.as_mut_ptr())).cast_signed() != 0 {
            return 0;
        }
        bpf_res_spin_unlock(res_lock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn res_spin_lock_mismatch_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        elem: Option<&mut [u8; 4]>,
        res_lock: &mut [u8; 4],
    ) -> u64 {
        let Some(elem) = elem else {
            return 0;
        };
        if low32(bpf_res_spin_lock(res_lock.as_mut_ptr())).cast_signed() != 0 {
            return 0;
        }
        bpf_res_spin_unlock(elem.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn res_spin_lock_irq_mismatch_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        elem: Option<&mut [u8; 4]>,
        res_lock: &mut [u8; 4],
    ) -> u64 {
        let mut f1 = MaybeUninit::<u64>::uninit();
        if elem.is_none() {
            return 0;
        }
        bpf_local_irq_save(f1.as_mut_ptr());
        if low32(bpf_res_spin_lock(res_lock.as_mut_ptr())).cast_signed() != 0 {
            return 0;
        }
        bpf_res_spin_unlock_irqrestore(res_lock.as_mut_ptr(), f1.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn res_spin_lock_irq_mismatch_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        elem: Option<&mut [u8; 4]>,
        res_lock: &mut [u8; 4],
    ) -> u64 {
        let mut f1 = MaybeUninit::<u64>::uninit();
        if elem.is_none() {
            return 0;
        }
        if low32(bpf_res_spin_lock_irqsave(
            res_lock.as_mut_ptr(),
            f1.as_mut_ptr(),
        ))
        .cast_signed()
            != 0
        {
            return 0;
        }
        bpf_res_spin_unlock(res_lock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn res_spin_lock_ooo(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        elem: Option<&mut [u8; 4]>,
        res_lock: &mut [u8; 4],
    ) -> u64 {
        let Some(elem) = elem else {
            return 0;
        };
        if low32(bpf_res_spin_lock(res_lock.as_mut_ptr())).cast_signed() != 0 {
            return 0;
        }
        if low32(bpf_res_spin_lock(elem.as_mut_ptr())).cast_signed() != 0 {
            bpf_res_spin_unlock(res_lock.as_mut_ptr());
            return 0;
        }
        bpf_res_spin_unlock(elem.as_mut_ptr());
        bpf_res_spin_unlock(res_lock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn res_spin_lock_ooo_irq(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        elem: Option<&mut [u8; 4]>,
        res_lock: &mut [u8; 4],
    ) -> u64 {
        let mut f1 = MaybeUninit::<u64>::uninit();
        let mut f2 = MaybeUninit::<u64>::uninit();
        let Some(elem) = elem else {
            return 0;
        };
        if low32(bpf_res_spin_lock_irqsave(
            res_lock.as_mut_ptr(),
            f1.as_mut_ptr(),
        ))
        .cast_signed()
            != 0
        {
            return 0;
        }
        if low32(bpf_res_spin_lock_irqsave(
            elem.as_mut_ptr(),
            f2.as_mut_ptr(),
        ))
        .cast_signed()
            != 0
        {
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

    pending!(res_spin_lock_ooo, res_spin_lock_ooo_irq => [LinuxSafe, XDP]);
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
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lock1: &mut [u8; 4],
        lock2: &mut [u8; 4],
    ) -> u64 {
        if low32(bpf_res_spin_lock(lock1.as_mut_ptr())).cast_signed() != 0 {
            return 0;
        }
        if low32(bpf_res_spin_lock(lock2.as_mut_ptr())).cast_signed() != 0 {
            bpf_res_spin_unlock(lock1.as_mut_ptr());
            return 0;
        }
        bpf_res_spin_unlock(lock1.as_mut_ptr());
        bpf_res_spin_unlock(lock2.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn res_spin_lock_bad_off(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        elem: Option<&mut [u8; 4]>,
    ) -> u64 {
        let Some(elem) = elem else {
            return 0;
        };
        bpf_res_spin_lock(elem.as_mut_ptr().wrapping_add(1));
        0
    }

    #[inline(never)]
    fn res_spin_lock_var_off(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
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
    fn res_spin_lock_no_lock_map(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: &mut [u8; 8],
    ) -> u64 {
        bpf_res_spin_lock(value.as_mut_ptr().wrapping_add(1));
        0
    }

    #[inline(never)]
    fn res_spin_lock_no_lock_kptr(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let Some(p) = bpf_obj_new_impl(local_type_id, ptr::null_mut()) else {
            return 0;
        };
        bpf_res_spin_lock(p.as_ptr().cast_mut());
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
    fn irq_save_bad_arg(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        global_flags: &mut u64,
    ) -> u64 {
        bpf_local_irq_save(ptr::from_mut(global_flags));
        0
    }

    #[inline(never)]
    fn irq_restore_bad_arg(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        global_flags: &mut u64,
    ) -> u64 {
        bpf_local_irq_restore(ptr::from_mut(global_flags));
        0
    }

    #[inline(never)]
    fn irq_restore_missing_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags1.as_mut_ptr());
        bpf_local_irq_save(flags2.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_missing_3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        let mut flags3 = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags1.as_mut_ptr());
        bpf_local_irq_save(flags2.as_mut_ptr());
        bpf_local_irq_save(flags3.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_missing_3_minus_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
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
    fn irq_restore_missing_1_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        local_irq_save(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_missing_2_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        local_irq_save(flags1.as_mut_ptr());
        local_irq_save(flags2.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_missing_3_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        let mut flags3 = MaybeUninit::<u64>::uninit();
        local_irq_save(flags1.as_mut_ptr());
        local_irq_save(flags2.as_mut_ptr());
        local_irq_save(flags3.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_missing_3_minus_2_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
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
    fn irq_balance(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        local_irq_save(flags.as_mut_ptr());
        local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_balance_n(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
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
    fn irq_balance_subprog(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        local_irq_balance();
        0
    }

    pending!(
        irq_balance,
        irq_balance_n,
        irq_balance_subprog,
        => [LinuxSafe, XDP]
    );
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
    fn irq_sleepable_helper(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let mut flags = MaybeUninit::<u64>::uninit();
        let mut data = MaybeUninit::<u32>::uninit();
        local_irq_save(flags.as_mut_ptr());
        bpf_copy_from_user(data.as_mut_ptr().cast(), 4, ptr::null());
        local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_sleepable_kfunc(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let mut flags = MaybeUninit::<u64>::uninit();
        let mut data = MaybeUninit::<u32>::uninit();
        local_irq_save(flags.as_mut_ptr());
        bpf_copy_from_user_str(data.as_mut_ptr().cast(), 4, ptr::null(), 0);
        local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn global_local_irq_balance() -> i32 {
        global();
        local_irq_balance_n();
        0
    }

    #[inline(never)]
    fn irq_global_subprog(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags.as_mut_ptr());
        global_local_irq_balance();
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_ooo(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags1.as_mut_ptr());
        bpf_local_irq_save(flags2.as_mut_ptr());
        bpf_local_irq_restore(flags1.as_mut_ptr());
        bpf_local_irq_restore(flags2.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_ooo_3(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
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
    fn irq_restore_3_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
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
    fn irq_restore_4_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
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
    fn irq_restore_ooo_3_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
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
    fn irq_restore_invalid(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags: u64 = 0xfaceb00c;
        bpf_local_irq_save(flags1.as_mut_ptr());
        bpf_local_irq_restore(ptr::from_mut(&mut flags));
        0
    }

    #[inline(never)]
    fn irq_save_invalid(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags1.as_mut_ptr());
        bpf_local_irq_save(flags1.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_restore_iter(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        bpf_iter_num_new(it.as_mut_ptr().cast(), 0, 42);
        bpf_local_irq_restore(it.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_save_iter(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut it = MaybeUninit::<u64>::uninit();
        bpf_iter_num_new(it.as_mut_ptr().cast(), 0, 42);
        bpf_local_irq_save(it.as_mut_ptr());
        bpf_local_irq_restore(it.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_flag_overwrite(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags.as_mut_ptr());
        flags.write(0xdeadbeef);
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_flag_overwrite_partial(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let mut flags = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags.as_mut_ptr());
        store8(flags.as_mut_ptr().cast(), 1, 0xff);
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    pending!(irq_global_subprog, irq_restore_3_subprog => [LinuxSafe, XDP]);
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
        global();
        if i != 0 {
            bpf_trace_printk(FMT.as_ptr(), 3);
        }
        i
    }

    #[inline(never)]
    fn global_sleepable_helper_subprog(mut i: i32) -> i32 {
        global();
        if i != 0 {
            bpf_copy_from_user(ptr::from_mut(&mut i).cast(), 4, ptr::null());
        }
        i
    }

    #[inline(never)]
    fn global_sleepable_kfunc_subprog(mut i: i32) -> i32 {
        global();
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
        global();
        if i == 0 {
            global_sleepable_kfunc_subprog(i);
        }
        i
    }

    #[inline(never)]
    fn irq_ooo_refs_array(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let mut flags = MaybeUninit::<[u64; 4]>::uninit();
        let flags = flags.as_mut_ptr().cast::<u64>();
        bpf_local_irq_save(flags);
        let Some(p) = bpf_obj_new_impl(local_type_id, ptr::null_mut()) else {
            bpf_local_irq_restore(flags);
            return 0;
        };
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
    fn irq_non_sleepable_global_subprog(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut flags = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags.as_mut_ptr());
        global_subprog(0);
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_sleepable_helper_global_subprog(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut flags = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags.as_mut_ptr());
        global_sleepable_helper_subprog(0);
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn irq_sleepable_global_subprog_indirect(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut flags = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags.as_mut_ptr());
        global_subprog_calling_sleepable_global(0);
        bpf_local_irq_restore(flags.as_mut_ptr());
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn irq_ooo_lock_cond_inv(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lockA: &mut [u8; 4],
        lockB: &mut [u8; 4],
    ) -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        if low32(bpf_res_spin_lock_irqsave(
            lockA.as_mut_ptr(),
            flags1.as_mut_ptr(),
        ))
        .cast_signed()
            != 0
        {
            return 0;
        }
        if low32(bpf_res_spin_lock_irqsave(
            lockB.as_mut_ptr(),
            flags2.as_mut_ptr(),
        ))
        .cast_signed()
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
    fn irq_wrong_kfunc_class_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lockA: &mut [u8; 4],
    ) -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        if low32(bpf_res_spin_lock_irqsave(
            lockA.as_mut_ptr(),
            flags1.as_mut_ptr(),
        ))
        .cast_signed()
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
    fn irq_wrong_kfunc_class_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lockA: &mut [u8; 4],
    ) -> u64 {
        let mut flags1 = MaybeUninit::<u64>::uninit();
        let mut flags2 = MaybeUninit::<u64>::uninit();
        bpf_local_irq_save(flags1.as_mut_ptr());
        if low32(bpf_res_spin_lock_irqsave(
            lockA.as_mut_ptr(),
            flags2.as_mut_ptr(),
        ))
        .cast_signed()
            != 0
        {
            return 0;
        }
        bpf_local_irq_restore(flags2.as_mut_ptr());
        bpf_res_spin_unlock_irqrestore(lockA.as_mut_ptr(), flags1.as_mut_ptr());
        0
    }

    pending!(irq_non_sleepable_global_subprog => [LinuxSafe, XDP]);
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
    fn preempt_lock_missing_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        bpf_preempt_disable();
        0
    }

    #[inline(never)]
    fn preempt_lock_missing_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        bpf_preempt_disable();
        bpf_preempt_disable();
        0
    }

    #[inline(never)]
    fn preempt_lock_missing_3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        bpf_preempt_disable();
        bpf_preempt_disable();
        bpf_preempt_disable();
        0
    }

    #[inline(never)]
    fn preempt_lock_missing_3_minus_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        bpf_preempt_disable();
        bpf_preempt_disable();
        bpf_preempt_disable();
        bpf_preempt_enable();
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_lock_missing_1_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        preempt_disable();
        0
    }

    #[inline(never)]
    fn preempt_lock_missing_2_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        preempt_disable();
        preempt_disable();
        0
    }

    #[inline(never)]
    fn preempt_lock_missing_2_minus_1_subprog(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        preempt_disable();
        preempt_disable();
        preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_balance(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        bpf_preempt_disable();
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_balance_subprog_test(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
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
        global();
        preempt_balance_subprog();
        0
    }

    #[inline(never)]
    fn global_subprog(i: i32) -> i32 {
        global();
        if i != 0 {
            bpf_trace_printk(FMT.as_ptr(), 3);
        }
        i
    }

    #[inline(never)]
    fn global_sleepable_helper_subprog(mut i: i32) -> i32 {
        global();
        if i != 0 {
            bpf_copy_from_user(ptr::from_mut(&mut i).cast(), 4, ptr::null());
        }
        i
    }

    #[inline(never)]
    fn global_sleepable_kfunc_subprog(mut i: i32) -> i32 {
        global();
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
        global();
        if i == 0 {
            global_sleepable_kfunc_subprog(i);
        }
        i
    }

    #[inline(never)]
    fn preempt_sleepable_helper(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let mut data = MaybeUninit::<u32>::uninit();
        bpf_preempt_disable();
        bpf_copy_from_user(data.as_mut_ptr().cast(), 4, ptr::null());
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_sleepable_get_stack(
        context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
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
    fn preempt_sleepable_get_task_stack(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> u64 {
        sleepable();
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
    fn sleepable_get_stack(context: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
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
    fn sleepable_get_task_stack(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
    ) -> u64 {
        sleepable();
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
    fn preempt_sleepable_kfunc(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let mut data = MaybeUninit::<u32>::uninit();
        bpf_preempt_disable();
        bpf_copy_from_user_str(data.as_mut_ptr().cast(), 4, ptr::null(), 0);
        bpf_preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_global_subprog_test(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        preempt_disable();
        preempt_global_subprog();
        preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_global_sleepable_helper_subprog(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        preempt_disable();
        let mark = load32(ptr::from_ref(context).cast::<u8>(), 8);
        if mark != 0 {
            global_sleepable_helper_subprog(low32(mark).cast_signed());
        }
        preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_global_sleepable_kfunc_subprog(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        preempt_disable();
        let mark = load32(ptr::from_ref(context).cast::<u8>(), 8);
        if mark != 0 {
            global_sleepable_kfunc_subprog(low32(mark).cast_signed());
        }
        preempt_enable();
        0
    }

    #[inline(never)]
    fn preempt_global_sleepable_subprog_indirect(
        context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        preempt_disable();
        let mark = load32(ptr::from_ref(context).cast::<u8>(), 8);
        if mark != 0 {
            global_subprog_calling_sleepable_global(low32(mark).cast_signed());
        }
        preempt_enable();
        0
    }

    holds!(
        sleepable_get_stack,
        preempt_global_subprog_test,
        => [LinuxSafe, XDP]
    );
    pending!(sleepable_get_task_stack => [LinuxSafe, XDP]);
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

/// `progs/test_spin_lock_fail.c:35` to `:82`, `lock_id_kptr_preserve`,
/// `lock_id_global_zero`, `lock_id_mapval_preserve` and
/// `lock_id_innermapval_preserve`: a new `struct foo` (`lock` 0, `data` 4,
/// 8 bytes), the lock `lockA` of `.data.A`, the value of `array_map` and the
/// value of the inner map of `map_of_maps` for the key 0, each handed to
/// `bpf_this_cpu_ptr` past its null check. `SEC("?tc")` with the table
/// `spin_lock_fail_tests` of `prog_tests/spin_lock.c`, which loads each
/// program alone and states `ASSERT_ERR(ret, "test_spin_lock_fail__load
/// must fail")` with the log lines "R1 type=ptr_ expected=percpu_ptr_" past
/// `R0=ptr_foo(id=2) R1=ptr_foo(id=2) refs=2`, "R1 type=map_value
/// expected=percpu_ptr_" past `R1=map_value(map=.data.A,ks=4,vs=4)`, past
/// `R0=map_value(id=1,map=array_map,ks=4,vs=8)` and past
/// `R0=map_value(id=2,ks=4,vs=8)`: the kernel ends the four loads.
const _: () = {
    #[inline(never)]
    fn lock_id_kptr_preserve(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let Some(f) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        bpf_this_cpu_ptr(f.as_ptr());
        0
    }

    #[inline(never)]
    fn lock_id_global_zero(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lock_a: &mut [u8; 4],
    ) -> u64 {
        bpf_this_cpu_ptr(lock_a.as_ptr());
        0
    }

    #[inline(never)]
    fn lock_id_mapval_preserve(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let Some(f) = value else {
            return 0;
        };
        bpf_this_cpu_ptr(f.as_ptr());
        0
    }

    #[inline(never)]
    fn lock_id_innermapval_preserve(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        map: Option<&u8>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        if map.is_none() {
            return 0;
        }
        let Some(f) = value else {
            return 0;
        };
        bpf_this_cpu_ptr(f.as_ptr());
        0
    }

    breaks!(
        lock_id_kptr_preserve,
        lock_id_global_zero,
        lock_id_mapval_preserve,
        lock_id_innermapval_preserve,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_spin_lock_fail.c:84` to `:201`, the `lock_id_mismatch_*`
/// programs: the `CHECK` programs look up the inner map of `map_of_maps`
/// and its value `iv`, the value `v` of `array_map` for the key 0 and
/// allocate `f1` and `f2` of `struct foo`, returning 0 at the first null
/// answer (dropping `f1` where `f2` stands null), then take one lock (`A`)
/// and release another (`B`): `&f1->lock`, `&f2->lock`, `lockA` (`.data.A`),
/// `lockB` (`.data.B`), `&v->lock` and `&iv->lock`;
/// `lock_id_mismatch_mapval_mapval` takes the lock of one lookup of
/// `array_map` and releases the lock of a second lookup of it, writing
/// `data` 42 between; `lock_id_mismatch_innermapval_innermapval1` does the
/// same with two lookups in one inner map, and `..._innermapval2` with a
/// lookup of `map_of_maps` before each. `SEC("?tc")` with the table
/// `spin_lock_fail_tests` of `prog_tests/spin_lock.c`, which states
/// `ASSERT_ERR` with "bpf_spin_unlock of different lock" for the 17
/// programs: the kernel ends the 17 loads.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro check(
        [$map:ident $iv:ident $v:ident $f1:ident $f2:ident]
        $($name:ident($($param:ident: $ty:ty),*) => $a:expr, $b:expr;)+
    ) {
        $(
            #[inline(never)]
            #[allow(unused_variables)]
            fn $name(
                _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
                $map: Option<&u8>,
                $iv: Option<&mut [u8; 8]>,
                $v: Option<&mut [u8; 8]>,
                local_type_id: u64,
                $($param: $ty),*
            ) -> u64 {
                let Some($map) = $map else {
                    return 0;
                };
                let Some($iv) = $iv else {
                    return 0;
                };
                let Some($v) = $v else {
                    return 0;
                };
                let Some($f1) = bpf_obj_new(local_type_id) else {
                    return 0;
                };
                let Some($f2) = bpf_obj_new(local_type_id) else {
                    bpf_obj_drop($f1);
                    return 0;
                };
                bpf_spin_lock($a);
                bpf_spin_unlock($b);
                0
            }
        )+
    }

    check!(
        [map iv v f1 f2]
        lock_id_mismatch_kptr_kptr() => f1.as_ptr().cast_mut(), f2.as_ptr().cast_mut();
        lock_id_mismatch_kptr_global(lock_a: &mut [u8; 4]) => f1.as_ptr().cast_mut(), lock_a.as_mut_ptr();
        lock_id_mismatch_kptr_mapval() => f1.as_ptr().cast_mut(), v.as_mut_ptr();
        lock_id_mismatch_kptr_innermapval() => f1.as_ptr().cast_mut(), iv.as_mut_ptr();
        lock_id_mismatch_global_global(lock_a: &mut [u8; 4], lock_b: &mut [u8; 4]) => lock_a.as_mut_ptr(), lock_b.as_mut_ptr();
        lock_id_mismatch_global_kptr(lock_a: &mut [u8; 4]) => lock_a.as_mut_ptr(), f1.as_ptr().cast_mut();
        lock_id_mismatch_global_mapval(lock_a: &mut [u8; 4]) => lock_a.as_mut_ptr(), v.as_mut_ptr();
        lock_id_mismatch_global_innermapval(lock_a: &mut [u8; 4]) => lock_a.as_mut_ptr(), iv.as_mut_ptr();
        lock_id_mismatch_mapval_kptr() => v.as_mut_ptr(), f1.as_ptr().cast_mut();
        lock_id_mismatch_mapval_global(lock_b: &mut [u8; 4]) => v.as_mut_ptr(), lock_b.as_mut_ptr();
        lock_id_mismatch_mapval_innermapval() => v.as_mut_ptr(), iv.as_mut_ptr();
        lock_id_mismatch_innermapval_kptr() => iv.as_mut_ptr(), f1.as_ptr().cast_mut();
        lock_id_mismatch_innermapval_global(lock_a: &mut [u8; 4]) => iv.as_mut_ptr(), lock_a.as_mut_ptr();
        lock_id_mismatch_innermapval_mapval() => iv.as_mut_ptr(), v.as_mut_ptr();
    );

    #[inline(never)]
    fn lock_id_mismatch_mapval_mapval(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let Some(f1) = first else {
            return 0;
        };
        let Some(f2) = second else {
            return 0;
        };
        bpf_spin_lock(f1.as_mut_ptr());
        store32(f1.as_mut_ptr(), 4, 42);
        bpf_spin_unlock(f2.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn lock_id_mismatch_innermapval_innermapval1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        map: Option<&u8>,
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        if map.is_none() {
            return 0;
        }
        let Some(f1) = first else {
            return 0;
        };
        let Some(f2) = second else {
            return 0;
        };
        bpf_spin_lock(f1.as_mut_ptr());
        store32(f1.as_mut_ptr(), 4, 42);
        bpf_spin_unlock(f2.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn lock_id_mismatch_innermapval_innermapval2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        map: Option<&u8>,
        first: Option<&mut [u8; 8]>,
        map2: Option<&u8>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        if map.is_none() {
            return 0;
        }
        let Some(f1) = first else {
            return 0;
        };
        if map2.is_none() {
            return 0;
        }
        let Some(f2) = second else {
            return 0;
        };
        bpf_spin_lock(f1.as_mut_ptr());
        store32(f1.as_mut_ptr(), 4, 42);
        bpf_spin_unlock(f2.as_mut_ptr());
        0
    }

    breaks!(
        lock_id_mismatch_kptr_kptr,
        lock_id_mismatch_kptr_global,
        lock_id_mismatch_kptr_mapval,
        lock_id_mismatch_kptr_innermapval,
        lock_id_mismatch_global_global,
        lock_id_mismatch_global_kptr,
        lock_id_mismatch_global_mapval,
        lock_id_mismatch_global_innermapval,
        lock_id_mismatch_mapval_mapval,
        lock_id_mismatch_mapval_kptr,
        lock_id_mismatch_mapval_global,
        lock_id_mismatch_mapval_innermapval,
        lock_id_mismatch_innermapval_innermapval1,
        lock_id_mismatch_innermapval_innermapval2,
        lock_id_mismatch_innermapval_kptr,
        lock_id_mismatch_innermapval_global,
        lock_id_mismatch_innermapval_mapval,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_spin_lock_fail.c:205` to `:316`, the global functions called
/// inside the region of `lockA` (`.data.A`) where `ctx->mark` (8 of `struct
/// __sk_buff`) stands 42: `global_subprog(ctx)`, which adds `ctx->protocol`
/// (16) and `ctx->mark`; the static `static_subprog_call_global(ctx)`, which
/// returns 0 where `ctx->protocol` stands nonzero and adds `ctx->len` (0) and
/// `global_subprog(ctx)` otherwise; in `syscall` programs,
/// `global_sleepable_helper_subprog(ctx->mark)`, which calls
/// `bpf_copy_from_user(&i, sizeof(i), NULL)` for a nonzero `i`,
/// `global_sleepable_kfunc_subprog(ctx->mark)`, which calls
/// `bpf_copy_from_user_str(&i, sizeof(i), NULL, 0)` for a nonzero `i` and
/// then `global_subprog_int(i)` (`bpf_printk("%p", &i)` for a nonzero `i`),
/// and `global_subprog_calling_sleepable_global(ctx->mark)`, which calls
/// `global_sleepable_kfunc_subprog(i)` for a zero `i`. The table
/// `spin_lock_fail_tests` of `prog_tests/spin_lock.c` states `ASSERT_ERR`
/// with "global function calls are not allowed while holding a lock" five
/// times: the kernel ends the five loads.
const _: () = {
    #[inline(never)]
    fn global_subprog(ctx: *const SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        global();
        let mut ret: i32 = 0;
        let protocol = low32(load32(ctx.cast::<u8>(), 16)).cast_signed();
        if protocol != 0 {
            ret = ret.wrapping_add(protocol);
        }
        ret.wrapping_add(low32(load32(ctx.cast::<u8>(), 8)).cast_signed())
    }

    #[inline(never)]
    fn static_subprog_call_global(
        ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> i32 {
        let ret: i32 = 0;
        if load32(ptr::from_ref(ctx).cast::<u8>(), 16) != 0 {
            return ret;
        }
        ret.wrapping_add(
            low32(load32(ptr::from_ref(ctx).cast::<u8>(), 0)).cast_signed(),
        )
        .wrapping_add(global_subprog(ptr::from_ref(ctx)))
    }

    #[inline(never)]
    fn lock_global_subprog_call1(
        ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lock_a: &mut [u8; 4],
    ) -> u64 {
        let mut ret: i32 = 0;
        bpf_spin_lock(lock_a.as_mut_ptr());
        if load32(ptr::from_ref(ctx).cast::<u8>(), 8) == 42 {
            ret = global_subprog(ptr::from_ref(ctx));
        }
        bpf_spin_unlock(lock_a.as_mut_ptr());
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn lock_global_subprog_call2(
        ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lock_a: &mut [u8; 4],
    ) -> u64 {
        let mut ret: i32 = 0;
        bpf_spin_lock(lock_a.as_mut_ptr());
        if load32(ptr::from_ref(ctx).cast::<u8>(), 8) == 42 {
            ret = static_subprog_call_global(ctx);
        }
        bpf_spin_unlock(lock_a.as_mut_ptr());
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn global_subprog_int(i: i32) -> i32 {
        global();
        if i != 0 {
            let fmt = *b"%p\0";
            bpf_trace_printk(fmt.as_ptr(), 3);
        }
        i
    }

    #[inline(never)]
    fn global_sleepable_helper_subprog(i: i32) -> i32 {
        global();
        let mut i = i;
        if i != 0 {
            bpf_copy_from_user((&raw mut i).cast(), 4, ptr::null());
        }
        i
    }

    #[inline(never)]
    fn global_sleepable_kfunc_subprog(i: i32) -> i32 {
        global();
        let mut i = i;
        if i != 0 {
            bpf_copy_from_user_str((&raw mut i).cast(), 4, ptr::null(), 0);
        }
        global_subprog_int(i);
        i
    }

    #[inline(never)]
    fn global_subprog_calling_sleepable_global(i: i32) -> i32 {
        global();
        if i == 0 {
            global_sleepable_kfunc_subprog(i);
        }
        i
    }

    #[inline(never)]
    fn lock_global_sleepable_helper_subprog(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        lock_a: &mut [u8; 4],
        ctx: &SkBuff<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut ret: i32 = 0;
        bpf_spin_lock(lock_a.as_mut_ptr());
        let mark =
            low32(load32(ptr::from_ref(ctx).cast::<u8>(), 8)).cast_signed();
        if mark == 42 {
            ret = global_sleepable_helper_subprog(mark);
        }
        bpf_spin_unlock(lock_a.as_mut_ptr());
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn lock_global_sleepable_kfunc_subprog(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        lock_a: &mut [u8; 4],
        ctx: &SkBuff<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut ret: i32 = 0;
        bpf_spin_lock(lock_a.as_mut_ptr());
        let mark =
            low32(load32(ptr::from_ref(ctx).cast::<u8>(), 8)).cast_signed();
        if mark == 42 {
            ret = global_sleepable_kfunc_subprog(mark);
        }
        bpf_spin_unlock(lock_a.as_mut_ptr());
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn lock_global_sleepable_subprog_indirect(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        lock_a: &mut [u8; 4],
        ctx: &SkBuff<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let mut ret: i32 = 0;
        bpf_spin_lock(lock_a.as_mut_ptr());
        let mark =
            low32(load32(ptr::from_ref(ctx).cast::<u8>(), 8)).cast_signed();
        if mark == 42 {
            ret = global_subprog_calling_sleepable_global(mark);
        }
        bpf_spin_unlock(lock_a.as_mut_ptr());
        i64::from(ret).cast_unsigned()
    }

    breaks!(
        lock_global_subprog_call1,
        lock_global_subprog_call2,
        lock_global_sleepable_helper_subprog,
        lock_global_sleepable_kfunc_subprog,
        lock_global_sleepable_subprog_indirect,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_spin_lock_fail.c:318` to `:378`,
/// `callback_value_lock_identity` and
/// `callback_inner_map_value_lock_identity`: `bpf_for_each_map_elem` walks
/// the 2-entry array `callback_array_map` of `struct foo` (or the inner map
/// of `map_of_maps` for the key 0) with a callback that keeps its `value` in
/// a `struct callback_ctx` and walks the same array (or the inner map for
/// the key 1) with `lock_different_value`, which takes the lock of its own
/// `value` and releases the lock of the `value` the context holds.
/// `SEC("?tc")` with the table `spin_lock_fail_tests` of
/// `prog_tests/spin_lock.c`, which states `ASSERT_ERR` with
/// "bpf_spin_unlock of different lock" twice: the kernel ends both loads.
/// The map `map_of_maps` a callback looks up reads as the `static` of the
/// block the callback reaches it through.
const _: () = {
    /// `struct foo` (`progs/test_spin_lock_fail.c`, 8 bytes): `lock` 0, `data`
    /// 4.
    #[repr(C)]
    struct Foo {
        lock: BpfSpinLock,
        data: i32,
    }

    static CALLBACK_ARRAY_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 2, 0).value::<Foo>();

    static MAP_OF_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 2, 0)
            .inner(&MAP_OF_MAPS_INNER);
    static MAP_OF_MAPS_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);

    #[inline(never)]
    extern "C" fn lock_different_value(
        _map: *const BpfMap,
        _key: *const u8,
        value: *mut u8,
        ctx: *mut u8,
    ) -> i64 {
        bpf_spin_lock(value);
        let other: *mut u8 =
            ptr::with_exposed_provenance_mut(offset(load64(ctx, 0)));
        bpf_spin_unlock(other);
        0
    }

    #[inline(never)]
    extern "C" fn nest_lock_different_value(
        map: *const BpfMap,
        _key: *const u8,
        value: *mut u8,
        _data: *mut u8,
    ) -> i64 {
        let mut ctx = value;
        bpf_for_each_map_elem(
            map,
            lock_different_value,
            (&raw mut ctx).cast(),
            0,
        );
        0
    }

    #[inline(never)]
    fn callback_value_lock_identity(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let callback_array_map = &raw const CALLBACK_ARRAY_MAP;
        bpf_for_each_map_elem(
            callback_array_map,
            nest_lock_different_value,
            ptr::null_mut(),
            0,
        );
        0
    }

    #[inline(never)]
    extern "C" fn nest_lock_different_inner_value(
        _map: *const BpfMap,
        _key: *const u8,
        value: *mut u8,
        _data: *mut u8,
    ) -> i64 {
        let mut ctx = value;
        let inner_key: i32 = 1;
        let inner_map = bpf_map_lookup_elem(
            &raw const MAP_OF_MAPS,
            (&raw const inner_key).cast(),
        );
        if inner_map.is_null() {
            return 0;
        }
        bpf_for_each_map_elem(
            inner_map.cast(),
            lock_different_value,
            (&raw mut ctx).cast(),
            0,
        );
        0
    }

    #[inline(never)]
    fn callback_inner_map_value_lock_identity(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let map_of_maps = &raw const MAP_OF_MAPS;
        let inner_key: i32 = 0;
        let inner_map =
            bpf_map_lookup_elem(map_of_maps, (&raw const inner_key).cast());
        if inner_map.is_null() {
            return 0;
        }
        bpf_for_each_map_elem(
            inner_map.cast(),
            nest_lock_different_inner_value,
            ptr::null_mut(),
            0,
        );
        0
    }

    breaks!(
        callback_value_lock_identity,
        callback_inner_map_value_lock_identity,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_spin_lock.c:49` to `:167`, the programs
/// `test_spin_lock__open_and_load` loads together: `bpf_spin_lock_test`, a
/// `cgroup_skb/ingress` program, looks up `hmap` (`struct hmap_elem`: `cnt`
/// 0, `lock` 4, `test_padding` 8) for the key 0, inserting a zeroed value
/// and looking it up again where the first lookup answers null (returning
/// 1 at a second null answer), flips `cnt` between 0 and 1 under the lock
/// of the value, then, where the array `vqueue` (`struct bpf_vqueue`: `lock`
/// 0, `lasttime` 8, `credit` 16, `rate` 20) answers its value, adds
/// `((curtime - lasttime) * rate) >> 20` to `credit` under its lock for
/// `curtime = bpf_ktime_get_ns()`, stores `curtime`, caps `credit` at 100 and
/// takes 64 from it, and increments `cnt` (4) of the cgroup storage
/// `bpf_get_local_storage(&cls_map, 0)` answers (`lock` 0) under its lock,
/// returning `err`; `lock_static_subprog_call` calls the static
/// `static_subprog(ctx)` (0 where `ctx->protocol` stands nonzero, `ctx->len`
/// otherwise) inside the region of `lockA` where `ctx->mark` stands 42;
/// `lock_static_subprog_lock` releases the lock the static
/// `static_subprog_lock` takes and returns holding; and
/// `lock_static_subprog_unlock` takes the lock the static
/// `static_subprog_unlock` releases. `prog_tests/spin_lock.c` states
/// `ASSERT_OK_PTR(test_spin_lock__open_and_load())` and runs
/// `bpf_spin_lock_test` with the return value 0: the kernel loads the four
/// programs.
const _: () = {
    /// `struct hmap_elem` (`progs/test_spin_lock.c`, 12 bytes): `cnt` 0, `lock`
    /// 4, `test_padding` 8.
    #[repr(C)]
    struct HmapElem {
        cnt: i32,
        lock: BpfSpinLock,
        test_padding: i32,
    }

    /// `struct cls_elem` (`progs/test_spin_lock.c`, 8 bytes): `lock` 0, `cnt`
    /// 4.
    #[repr(C)]
    struct ClsElem {
        lock: BpfSpinLock,
        cnt: i32,
    }

    static HMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 12, 1, 0).value::<HmapElem>();
    static CLS_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGROUP_STORAGE, 16, 8, 0, 0)
            .value::<ClsElem>();

    #[inline(never)]
    fn bpf_spin_lock_test(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_INGRESS>,
        first: Option<&mut [u8; 12]>,
        second: Option<&mut [u8; 12]>,
        vqueue: Option<&mut [u8; 24]>,
        curtime: u64,
    ) -> u64 {
        let hmap = &raw const HMAP;
        let cls_map = &raw const CLS_MAP;
        let max_credit: i32 = 100;
        let pkt_len: i32 = 64;
        let zero = [0_u8; 12];
        let key: i32 = 0;
        let mut err: u64 = 0;
        let val = if let Some(val) = first {
            val
        } else {
            bpf_map_update_elem(
                hmap,
                (&raw const key).cast(),
                zero.as_ptr(),
                0,
            );
            let Some(val) = second else {
                return 1;
            };
            val
        };
        let val = val.as_mut_ptr();
        bpf_spin_lock(val.wrapping_add(4));
        let cnt = low32(load32(val, 0));
        if cnt != 0 {
            store32(val, 0, u64::from(cnt.wrapping_sub(1)));
        } else {
            store32(val, 0, u64::from(cnt.wrapping_add(1)));
        }
        let cnt = low32(load32(val, 0));
        if cnt != 0 && cnt != 1 {
            err = 1;
        }
        bpf_spin_unlock(val.wrapping_add(4));
        let Some(q) = vqueue else {
            return err;
        };
        let q = q.as_mut_ptr();
        bpf_spin_lock(q);
        let delta = curtime.wrapping_sub(load64(q, 8));
        let add = delta.wrapping_mul(load32(q, 20)) >> 20;
        let credit = low32(load32(q, 16)).wrapping_add(low32(add));
        store32(q, 16, u64::from(credit));
        store64(q, 8, curtime);
        if low32(load32(q, 16)).cast_signed() > max_credit {
            store32(q, 16, u64::from(max_credit.cast_unsigned()));
        }
        let credit = low32(load32(q, 16)).cast_signed().wrapping_sub(pkt_len);
        store32(q, 16, u64::from(credit.cast_unsigned()));
        let _credit = low32(load32(q, 16));
        bpf_spin_unlock(q);
        let cls = bpf_get_local_storage(cls_map, 0);
        bpf_spin_lock(cls);
        store32(cls, 4, u64::from(low32(load32(cls, 4)).wrapping_add(1)));
        bpf_spin_unlock(cls);
        err
    }

    #[inline(never)]
    fn static_subprog(ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> i32 {
        let ret: i32 = 0;
        if load32(ptr::from_ref(ctx).cast::<u8>(), 16) != 0 {
            return ret;
        }
        ret.wrapping_add(
            low32(load32(ptr::from_ref(ctx).cast::<u8>(), 0)).cast_signed(),
        )
    }

    #[inline(never)]
    fn static_subprog_lock(
        lock_a: *mut u8,
        ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> i32 {
        let ret = static_subprog(ctx);
        bpf_spin_lock(lock_a);
        ret.wrapping_add(
            low32(load32(ptr::from_ref(ctx).cast::<u8>(), 0)).cast_signed(),
        )
    }

    #[inline(never)]
    fn static_subprog_unlock(
        lock_a: *mut u8,
        ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> i32 {
        let ret = static_subprog(ctx);
        bpf_spin_unlock(lock_a);
        ret.wrapping_add(
            low32(load32(ptr::from_ref(ctx).cast::<u8>(), 0)).cast_signed(),
        )
    }

    #[inline(never)]
    fn lock_static_subprog_call(
        ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lock_a: &mut [u8; 4],
    ) -> u64 {
        let mut ret: i32 = 0;
        bpf_spin_lock(lock_a.as_mut_ptr());
        if load32(ptr::from_ref(ctx).cast::<u8>(), 8) == 42 {
            ret = static_subprog(ctx);
        }
        bpf_spin_unlock(lock_a.as_mut_ptr());
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn lock_static_subprog_lock(
        ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lock_a: &mut [u8; 4],
    ) -> u64 {
        let ret = static_subprog_lock(lock_a.as_mut_ptr(), ctx);
        bpf_spin_unlock(lock_a.as_mut_ptr());
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn lock_static_subprog_unlock(
        ctx: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lock_a: &mut [u8; 4],
    ) -> u64 {
        bpf_spin_lock(lock_a.as_mut_ptr());
        let ret = static_subprog_unlock(lock_a.as_mut_ptr(), ctx);
        i64::from(ret).cast_unsigned()
    }

    pending!(
        bpf_spin_lock_test,
        lock_static_subprog_call,
        lock_static_subprog_lock,
        lock_static_subprog_unlock,
        => [LinuxSafe, XDP]
    );
};

/// `progs/res_spin_lock.c:25` to `:145`, the programs
/// `res_spin_lock__open_and_load` loads together over `arrmap` (64 entries
/// of the 4-byte `struct arr_elem` holding `lock`) and the `.data.A` and
/// `.data.B` locks `lockA` and `lockB`: `res_spin_lock_test` takes the lock
/// of the value of the key 0 through two lookups and releases both where the
/// second lock succeeds, returning `r != -EDEADLK` past the release of the
/// first; `res_spin_lock_test_AB` and `res_spin_lock_test_BA` take `lockA`
/// and `lockB` in both orders, releasing the second where it succeeds and
/// storing `-EDEADLK` into `err` where it fails; and
/// `res_spin_lock_test_held_lock_max` gathers 48 lock pointers (the keys 0 to
/// 33, then `i - 2` for `i` 34 to 47), takes the first 34, takes `locks[34]`
/// once more and releases every taken lock in the reverse order, returning
/// by the time `bpf_ktime_get_ns` measures. `prog_tests/res_spin_lock.c`
/// states `ASSERT_OK_PTR(skel, "res_spin_lock__open_and_load")`: the kernel
/// loads the four programs.
const _: () = {
    /// `struct arr_elem` (`progs/res_spin_lock.c`, 4 bytes): `lock` 0.
    #[repr(C)]
    struct ArrElem {
        lock: BpfResSpinLock,
    }

    static ARRMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 64, 0).value::<ArrElem>();

    #[inline(never)]
    fn res_spin_lock_test(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        elem1: Option<&mut [u8; 4]>,
        elem2: Option<&mut [u8; 4]>,
    ) -> u64 {
        let Some(elem1) = elem1 else {
            return u64::MAX;
        };
        let Some(elem2) = elem2 else {
            return u64::MAX;
        };
        let r = low32(bpf_res_spin_lock(elem1.as_mut_ptr())).cast_signed();
        if r != 0 {
            return i64::from(r).cast_unsigned();
        }
        let r = low32(bpf_res_spin_lock(elem2.as_mut_ptr())).cast_signed();
        if r == 0 {
            bpf_res_spin_unlock(elem2.as_mut_ptr());
            bpf_res_spin_unlock(elem1.as_mut_ptr());
            return u64::MAX;
        }
        bpf_res_spin_unlock(elem1.as_mut_ptr());
        u64::from(r != -35)
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn res_spin_lock_test_AB(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lock_a: &mut [u8; 4],
        lock_b: &mut [u8; 4],
    ) -> u64 {
        let r = low32(bpf_res_spin_lock(lock_a.as_mut_ptr())).cast_signed();
        if r != 0 {
            return u64::from(r == 0);
        }
        if low32(bpf_res_spin_lock(lock_b.as_mut_ptr())).cast_signed() == 0 {
            bpf_res_spin_unlock(lock_b.as_mut_ptr());
        }
        bpf_res_spin_unlock(lock_a.as_mut_ptr());
        0
    }

    #[inline(never)]
    #[allow(non_snake_case)]
    fn res_spin_lock_test_BA(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        lock_a: &mut [u8; 4],
        lock_b: &mut [u8; 4],
        err: &mut i32,
    ) -> u64 {
        let r = low32(bpf_res_spin_lock(lock_b.as_mut_ptr())).cast_signed();
        if r != 0 {
            return u64::from(r == 0);
        }
        if low32(bpf_res_spin_lock(lock_a.as_mut_ptr())).cast_signed() == 0 {
            bpf_res_spin_unlock(lock_a.as_mut_ptr());
        } else {
            *err = -35;
        }
        bpf_res_spin_unlock(lock_b.as_mut_ptr());
        if *err != 0 {
            return i64::from(*err).cast_unsigned();
        }
        0
    }

    #[inline(never)]
    fn res_spin_lock_test_held_lock_max(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let arrmap = &raw const ARRMAP;
        let mut locks: [*mut u8; 48] = [ptr::null_mut(); 48];
        let mut ret: i32 = 0;
        let mut i: i32 = 0;
        while i < 34 {
            let key: i32 = i;
            let e = bpf_map_lookup_elem(arrmap, (&raw const key).cast());
            if e.is_null() {
                return 1;
            }
            locks[i as usize] = e;
            i += 1;
        }
        while i < 48 {
            let key: i32 = i - 2;
            let e = bpf_map_lookup_elem(arrmap, (&raw const key).cast());
            if e.is_null() {
                return 1;
            }
            locks[i as usize] = e;
            i += 1;
        }
        let time_beg = bpf_ktime_get_ns();
        'end: {
            i = 0;
            while i < 34 {
                if low32(bpf_res_spin_lock(locks[i as usize])).cast_signed()
                    != 0
                {
                    break 'end;
                }
                i += 1;
            }
            ret = low32(bpf_res_spin_lock(locks[34])).cast_signed();
            if ret == 0 {
                bpf_res_spin_unlock(locks[34]);
                ret = 1;
                break 'end;
            }
            ret = if ret != -110 { 2 } else { 0 };
        }
        i -= 1;
        while i >= 0 {
            bpf_res_spin_unlock(locks[i as usize]);
            i -= 1;
        }
        let time = bpf_ktime_get_ns().wrapping_sub(time_beg);
        if ret != 0 {
            return i64::from(ret).cast_unsigned();
        }
        u64::from(time <= 1_000_000_000 / 4)
    }

    pending!(
        res_spin_lock_test,
        res_spin_lock_test_AB,
        res_spin_lock_test_BA,
        res_spin_lock_test_held_lock_max,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_map_lock.c:33` to `:61`, `bpf_map_lock_test`: a `cgroup/skb`
/// program that writes `rnd = bpf_get_prandom_u32()` into the 16 `var`
/// slots (4 to 64) of the value of the key 0 in `hash_map` and of
/// `array_map` (`struct hmap_elem` and `struct array_elem`: `lock` 0, `var`
/// 4), each under the lock of its value, returning 1 where a lookup answers
/// null and 0 otherwise. `prog_tests/map_lock.c` states
/// `CHECK_FAIL(err)` on `bpf_prog_test_load` as `BPF_PROG_TYPE_CGROUP_SKB`:
/// the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn bpf_map_lock_test(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        val: Option<&mut [u8; 68]>,
        q: Option<&mut [u8; 68]>,
        rnd: u32,
    ) -> u64 {
        let rnd = rnd.cast_signed();
        let _key: i32 = 0;
        let mut err: i32 = 1;
        'err: {
            let Some(val) = val else {
                break 'err;
            };
            let val = val.as_mut_ptr();
            bpf_spin_lock(val);
            let mut i: isize = 0;
            while i < 16 {
                store32(val, 4 + i * 4, u64::from(rnd.cast_unsigned()));
                i += 1;
            }
            bpf_spin_unlock(val);
            let Some(q) = q else {
                break 'err;
            };
            let q = q.as_mut_ptr();
            bpf_spin_lock(q);
            let mut i: isize = 0;
            while i < 16 {
                store32(q, 4 + i * 4, u64::from(rnd.cast_unsigned()));
                i += 1;
            }
            bpf_spin_unlock(q);
            err = 0;
        }
        bounded(i64::from(err).cast_unsigned(), 0, 1)
    }

    pending!(bpf_map_lock_test => [LinuxSafe, XDP]);
};

/// `progs/lru_lock_nmi.c:14` to `:31`, `oncpu`: a `perf_event` program that
/// updates the key `bpf_get_prandom_u32() % 128` of `lru_map` (an LRU hash
/// of 64 entries of `__u64`) with the frame value 1, or deletes it where the
/// low bit of a second `bpf_get_prandom_u32()` stands clear, then adds 1 to
/// the `.bss` global `hits` with `__sync_fetch_and_add` and returns 0.
/// `prog_tests/lru_lock_nmi.c` states `ASSERT_OK(err, "skel_load")` on
/// `lru_lock_nmi__load`: the kernel loads the program.
const _: () = {
    static LRU_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_LRU_HASH, 4, 8, 64, 0);

    #[inline(never)]
    fn oncpu(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
        first: u32,
        second: u32,
        hits: &mut i32,
    ) -> u64 {
        let lru_map = &raw const LRU_MAP;
        let key: u32 = first % 128;
        let do_update = second & 1 != 0;
        let val: u64 = 1;
        if do_update {
            bpf_map_update_elem(
                lru_map,
                (&raw const key).cast(),
                (&raw const val).cast(),
                0,
            );
        } else {
            bpf_map_delete_elem(lru_map, (&raw const key).cast());
        }
        // SAFETY: `hits` names the 4-byte `.bss` global the loader maps.
        unsafe { AtomicI32::from_ptr(ptr::from_mut(hits)) }
            .fetch_add(1, SeqCst);
        0
    }

    holds!(oncpu => [LinuxSafe, XDP]);
};

/// `progs/rcu_read_lock.c:40` to `:627`, the programs over the task storage
/// `map_a` (`long` values) and the `.bss` globals `user_data`, `target_pid`,
/// `key_serial`, `flags`, `task_storage_val`, `cgroup_id`,
/// `non_own_ref_key` and `rcu_untrusted_wq_flags`, each loaded alone
/// through `bpf_program__set_autoload` (`SEC("?fentry.s/...")`,
/// `SEC("?fentry/...")`, `SEC("?lsm.s/bpf")`, `SEC("?tp_btf/tcp_probe")`).
/// The fields stand at their offsets in the x86-64 kernel BTF:
/// `task->cgroups` 2768, `cgroups->dfl_cgrp` 128, `dfl_cgrp->kn` 296,
/// `kn->id` 96, `regs->ip` 128 of `struct pt_regs`, `sk->sk_wq` 256 and
/// `wq->flags` 32; `node->key` stands at 0 of `struct rcu_node_data`, the
/// kptr `node` at 0 of the 8-byte `struct rcu_node_stash` of `node_stash`.
/// `prog_tests/rcu_read_lock.c` states `ASSERT_OK(err, "skel_load")` for the
/// subtests `success` (thirteen programs loaded together) and
/// `rcuptr_acquire` (`task_acquire`), and `ASSERT_ERR(err, "skel_load")` for
/// each program of `inproper_region_tests` (`unmatched rcu read unlock`,
/// `BPF_EXIT instruction in main prog cannot be used inside
/// bpf_rcu_read_lock-ed region`, `sleepable helper ... in rcu_read_lock
/// region`, `kernel func bpf_lookup_user_key is sleepable within
/// rcu_read_lock region`) and of `rcuptr_misuse_tests` (the RCU pointer
/// used past its region): the kernel loads the fourteen programs and ends
/// the other fifteen.
const _: () = {
    static MAP_A: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC);

    #[inline(always)]
    fn probe64<T>(base: *const T, off: usize) -> u64 {
        let mut value: u64 = 0;
        bpf_probe_read_kernel((&raw mut value).cast(), 8, field_of(base, off));
        value
    }

    #[inline(never)]
    fn get_cgroup_id(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        target_pid: &u32,
        cgroup_id: &mut u64,
    ) -> u64 {
        sleepable();
        let task = bpf_get_current_task_btf();
        if task.pid.cast_unsigned() != *target_pid {
            return 0;
        }
        bpf_rcu_read_lock();
        'unlock: {
            let cgroups = rcu_pointer::<kernel::CssSet>(task.cgroups);
            if cgroups.as_ptr().is_null() {
                break 'unlock;
            }
            let dfl_cgrp = rcu_pointer::<kernel::Cgroup>(cgroups.dfl_cgrp);
            let kn = rcu_pointer::<kernel::KernfsNode>(dfl_cgrp.kn);
            *cgroup_id = kn.id;
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn task_succ(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        target_pid: &u32,
        task_storage_val: &mut u64,
    ) -> u64 {
        sleepable();
        let map_a = &raw const MAP_A;
        let mut init_val: i64 = 2;
        let task = bpf_get_current_task_btf();
        if task.pid.cast_unsigned() != *target_pid {
            return 0;
        }
        bpf_rcu_read_lock();
        let real_parent =
            Some(rcu_pointer::<kernel::TaskStruct>(task.real_parent).get());
        'out: {
            let Some(real_parent) = real_parent else {
                break 'out;
            };
            let ptr = bpf_task_storage_get(
                map_a,
                real_parent,
                (&raw mut init_val).cast(),
                1,
            );
            if ptr.is_null() {
                break 'out;
            }
            let ptr =
                bpf_task_storage_get(map_a, real_parent, ptr::null_mut(), 0);
            if ptr.is_null() {
                break 'out;
            }
            *task_storage_val = load64(ptr, 0);
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn no_lock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let _task = bpf_get_current_task_btf();
        ended();
        0
    }

    #[inline(never)]
    fn two_regions(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let map_a = &raw const MAP_A;
        let task = bpf_get_current_task_btf();
        bpf_rcu_read_lock();
        bpf_rcu_read_unlock();
        bpf_rcu_read_lock();
        let real_parent =
            Some(rcu_pointer::<kernel::TaskStruct>(task.real_parent).get());
        if let Some(real_parent) = real_parent {
            bpf_task_storage_get(map_a, real_parent, ptr::null_mut(), 0);
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn non_sleepable_1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let map_a = &raw const MAP_A;
        let task = bpf_get_current_task_btf();
        bpf_rcu_read_lock();
        let real_parent =
            Some(rcu_pointer::<kernel::TaskStruct>(task.real_parent).get());
        if let Some(real_parent) = real_parent {
            bpf_task_storage_get(map_a, real_parent, ptr::null_mut(), 0);
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn non_sleepable_2(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let map_a = &raw const MAP_A;
        bpf_rcu_read_lock();
        let task = bpf_get_current_task_btf();
        bpf_rcu_read_unlock();
        bpf_rcu_read_lock();
        let real_parent =
            Some(rcu_pointer::<kernel::TaskStruct>(task.real_parent).get());
        if let Some(real_parent) = real_parent {
            bpf_task_storage_get(map_a, real_parent, ptr::null_mut(), 0);
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn task_acquire(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let map_a = &raw const MAP_A;
        let task = bpf_get_current_task_btf();
        bpf_rcu_read_lock();
        let real_parent =
            Some(rcu_pointer::<kernel::TaskStruct>(task.real_parent).get());
        let gparent = real_parent.map(|parent| {
            rcu_pointer::<kernel::TaskStruct>(parent.real_parent).get()
        });
        'out: {
            if real_parent.is_none() {
                break 'out;
            }
            let Some(gparent) = gparent else {
                break 'out;
            };
            let Some(gparent) = bpf_task_acquire(gparent) else {
                break 'out;
            };
            bpf_task_storage_get(map_a, &gparent, ptr::null_mut(), 0);
            bpf_task_release(gparent);
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn miss_lock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let map_a = &raw const MAP_A;
        let task = bpf_get_current_task_btf();
        bpf_rcu_read_lock();
        bpf_task_storage_get(map_a, task, ptr::null_mut(), 0);
        bpf_rcu_read_unlock();
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn miss_unlock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let map_a = &raw const MAP_A;
        let task = bpf_get_current_task_btf();
        bpf_rcu_read_lock();
        bpf_task_storage_get(map_a, task, ptr::null_mut(), 0);
        0
    }

    #[inline(never)]
    fn non_sleepable_rcu_mismatch(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let map_a = &raw const MAP_A;
        let task = bpf_get_current_task_btf();
        bpf_rcu_read_lock();
        let real_parent =
            Some(rcu_pointer::<kernel::TaskStruct>(task.real_parent).get());
        let Some(real_parent) = real_parent else {
            return 0;
        };
        bpf_task_storage_get(map_a, real_parent, ptr::null_mut(), 0);
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn inproper_sleepable_helper(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        user_data: &mut u32,
    ) -> u64 {
        sleepable();
        let map_a = &raw const MAP_A;
        let mut value: u32 = 0;
        let task = bpf_get_current_task_btf();
        bpf_rcu_read_lock();
        let real_parent =
            Some(rcu_pointer::<kernel::TaskStruct>(task.real_parent).get());
        'out: {
            let Some(real_parent) = real_parent else {
                break 'out;
            };
            let regs = bpf_task_pt_regs(real_parent);
            if regs.is_null() {
                break 'out;
            }
            let ptr: *const u8 = ptr::with_exposed_provenance(offset(probe64(
                regs.cast::<kernel::PtRegs>(),
                field!(PtRegs, ip),
            )));
            bpf_copy_from_user_task((&raw mut value).cast(), 4, ptr, task, 0);
            *user_data = value;
            bpf_task_storage_get(map_a, real_parent, ptr::null_mut(), 0);
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn inproper_sleepable_kfunc(
        _context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::Bpf,
        >,
        key_serial: &i32,
        flags: &u64,
    ) -> u64 {
        sleepable();
        bpf_rcu_read_lock();
        let bkey =
            bpf_lookup_user_key(i64::from(*key_serial).cast_unsigned(), *flags);
        bpf_rcu_read_unlock();
        let Some(bkey) = bkey else {
            return u64::MAX;
        };
        bpf_key_put(bkey);
        0
    }

    #[inline(never)]
    fn nested_rcu_region(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let map_a = &raw const MAP_A;
        let task = bpf_get_current_task_btf();
        bpf_rcu_read_lock();
        bpf_rcu_read_lock();
        let real_parent =
            Some(rcu_pointer::<kernel::TaskStruct>(task.real_parent).get());
        if let Some(real_parent) = real_parent {
            bpf_task_storage_get(map_a, real_parent, ptr::null_mut(), 0);
        }
        bpf_rcu_read_unlock();
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn nested_rcu_region_unbalanced_1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let map_a = &raw const MAP_A;
        let task = bpf_get_current_task_btf();
        bpf_rcu_read_lock();
        bpf_rcu_read_lock();
        let real_parent =
            Some(rcu_pointer::<kernel::TaskStruct>(task.real_parent).get());
        if let Some(real_parent) = real_parent {
            bpf_task_storage_get(map_a, real_parent, ptr::null_mut(), 0);
        }
        bpf_rcu_read_unlock();
        bpf_rcu_read_unlock();
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn nested_rcu_region_unbalanced_2(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let map_a = &raw const MAP_A;
        let task = bpf_get_current_task_btf();
        bpf_rcu_read_lock();
        bpf_rcu_read_lock();
        bpf_rcu_read_lock();
        let real_parent =
            Some(rcu_pointer::<kernel::TaskStruct>(task.real_parent).get());
        if let Some(real_parent) = real_parent {
            bpf_task_storage_get(map_a, real_parent, ptr::null_mut(), 0);
        }
        bpf_rcu_read_unlock();
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn task_trusted_non_rcuptr(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let map_a = &raw const MAP_A;
        let task = bpf_get_current_task_btf();
        bpf_rcu_read_lock();
        let real_parent = rcu_pointer::<kernel::TaskStruct>(task.real_parent);
        let group_leader =
            rcu_pointer::<kernel::TaskStruct>(real_parent.group_leader);
        bpf_task_storage_get(map_a, group_leader.get(), ptr::null_mut(), 0);
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn task_untrusted_rcuptr(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let _task = bpf_get_current_task_btf();
        bpf_rcu_read_lock();
        bpf_rcu_read_unlock();
        ended();
        0
    }

    #[inline(never)]
    fn cross_rcu_region(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let _task = bpf_get_current_task_btf();
        bpf_rcu_read_lock();
        bpf_rcu_read_unlock();
        bpf_rcu_read_lock();
        ended();
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn static_subprog() -> i32 {
        let ret: i32 = 0;
        if low32(bpf_get_prandom_u32()) != 0 {
            return ret.wrapping_add(42);
        }
        ret.wrapping_add(low32(bpf_get_prandom_u32()).cast_signed())
    }

    #[inline(never)]
    fn global_subprog(a: u64) -> i32 {
        global();
        let ret = low32(a).cast_signed();
        ret.wrapping_add(static_subprog())
    }

    #[inline(never)]
    fn static_subprog_lock() -> i32 {
        let ret: i32 = 0;
        bpf_rcu_read_lock();
        if low32(bpf_get_prandom_u32()) != 0 {
            return ret.wrapping_add(42);
        }
        ret.wrapping_add(low32(bpf_get_prandom_u32()).cast_signed())
    }

    #[inline(never)]
    fn global_subprog_lock(a: u64) -> i32 {
        global();
        let ret = low32(a).cast_signed();
        ret.wrapping_add(static_subprog_lock())
    }

    #[inline(never)]
    fn static_subprog_unlock() -> i32 {
        let ret: i32 = 0;
        bpf_rcu_read_unlock();
        if low32(bpf_get_prandom_u32()) != 0 {
            return ret.wrapping_add(42);
        }
        ret.wrapping_add(low32(bpf_get_prandom_u32()).cast_signed())
    }

    #[inline(never)]
    fn global_subprog_unlock(a: u64) -> i32 {
        global();
        let ret = low32(a).cast_signed();
        ret.wrapping_add(static_subprog_unlock())
    }

    #[inline(never)]
    fn rcu_read_lock_subprog(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        prandom: u32,
    ) -> u64 {
        sleepable();
        let mut ret: i32 = 0;
        bpf_rcu_read_lock();
        if prandom != 0 {
            ret = ret.wrapping_add(static_subprog());
        }
        let _ret = ret;
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn rcu_read_lock_global_subprog(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        prandom: u32,
    ) -> u64 {
        sleepable();
        let mut ret: i32 = 0;
        bpf_rcu_read_lock();
        if prandom != 0 {
            ret = ret
                .wrapping_add(global_subprog(i64::from(ret).cast_unsigned()));
        }
        let _ret = ret;
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn rcu_read_lock_subprog_lock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let ret: i32 = 0;
        let _ret = ret.wrapping_add(static_subprog_lock());
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn rcu_read_lock_global_subprog_lock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let ret: i32 = 0;
        let _ret = ret
            .wrapping_add(global_subprog_lock(i64::from(ret).cast_unsigned()));
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn rcu_read_lock_subprog_unlock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let ret: i32 = 0;
        bpf_rcu_read_lock();
        let _ret = ret.wrapping_add(static_subprog_unlock());
        0
    }

    #[inline(never)]
    fn rcu_read_lock_global_subprog_unlock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let ret: i32 = 0;
        bpf_rcu_read_lock();
        let _ret = ret.wrapping_add(global_subprog_unlock(
            i64::from(ret).cast_unsigned(),
        ));
        0
    }

    #[inline(never)]
    fn global_sleepable_helper_subprog(mut i: i32) -> i32 {
        global();
        if i != 0 {
            bpf_copy_from_user((&raw mut i).cast(), 4, ptr::null());
        }
        i
    }

    #[inline(never)]
    fn global_sleepable_kfunc_subprog(mut i: i32) -> i32 {
        global();
        if i != 0 {
            bpf_copy_from_user_str((&raw mut i).cast(), 4, ptr::null(), 0);
        }
        global_subprog(i64::from(i).cast_unsigned());
        i
    }

    #[inline(never)]
    fn global_subprog_calling_sleepable_global(i: i32) -> i32 {
        global();
        if i == 0 {
            global_sleepable_kfunc_subprog(i);
        }
        i
    }

    #[inline(never)]
    fn rcu_read_lock_sleepable_helper_global_subprog(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let ret: i32 = 0;
        bpf_rcu_read_lock();
        let _ret = ret.wrapping_add(global_sleepable_helper_subprog(ret));
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn rcu_read_lock_sleepable_kfunc_global_subprog(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let ret: i32 = 0;
        bpf_rcu_read_lock();
        let _ret = ret.wrapping_add(global_sleepable_kfunc_subprog(ret));
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn rcu_read_lock_sleepable_global_subprog_indirect(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        let ret: i32 = 0;
        bpf_rcu_read_lock();
        let _ret =
            ret.wrapping_add(global_subprog_calling_sleepable_global(ret));
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn non_own_ref_untrusted_ld(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        stash: Option<&mut [u8; 8]>,
        non_own_ref_key: &mut i64,
    ) -> u64 {
        sleepable();
        let _key: i32 = 0;
        let Some(stash) = stash else {
            return 0;
        };
        bpf_rcu_read_lock();
        let node = load_kptr(stash.as_ptr(), 0);
        if node.is_null() {
            bpf_rcu_read_unlock();
            return 0;
        }
        bpf_rcu_read_unlock();
        *non_own_ref_key = probe64(node, 0).cast_signed();
        0
    }

    #[inline(never)]
    fn rcu_untrusted_union_ld(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        rcu_untrusted_wq_flags: &mut i64,
    ) -> u64 {
        let sk: *const u8 = trusted_argument::<kernel::Sock>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr()
        .cast::<u8>();
        let wq: *const u8 = ptr::with_exposed_provenance(offset(probe64(
            sk.cast::<kernel::Sock>(),
            field!(Sock, sk_wq),
        )));
        if wq.is_null() {
            return 0;
        }
        *rcu_untrusted_wq_flags =
            probe64(wq.cast::<kernel::SocketWq>(), field!(SocketWq, flags))
                .cast_signed();
        0
    }

    holds!(
        rcu_read_lock_subprog,
        rcu_read_lock_global_subprog,
        rcu_read_lock_subprog_lock,
        rcu_read_lock_subprog_unlock,
        => [LinuxSafe, XDP]
    );
    pending!(
        get_cgroup_id,
        task_succ,
        two_regions,
        non_sleepable_1,
        non_sleepable_2,
        nested_rcu_region,
        task_trusted_non_rcuptr,
        non_own_ref_untrusted_ld,
        rcu_untrusted_union_ld,
        task_acquire,
        => [LinuxSafe, XDP]
    );

    breaks!(
        miss_lock,
        no_lock,
        miss_unlock,
        non_sleepable_rcu_mismatch,
        inproper_sleepable_helper,
        inproper_sleepable_kfunc,
        nested_rcu_region_unbalanced_1,
        nested_rcu_region_unbalanced_2,
        rcu_read_lock_global_subprog_lock,
        rcu_read_lock_global_subprog_unlock,
        rcu_read_lock_sleepable_helper_global_subprog,
        rcu_read_lock_sleepable_kfunc_global_subprog,
        rcu_read_lock_sleepable_global_subprog_indirect,
        task_untrusted_rcuptr,
        cross_rcu_region,
        => [LinuxSafe, XDP]
    );
};
