//! Graphs: the red-black trees (`struct bpf_rb_root`) and linked lists
//! (`struct bpf_list_head`) of allocated objects a program links, walks and
//! unlinks under the `bpf_spin_lock` the BTF of the root or the head names;
//! the owning references the kernel turns into non-owning ones at a link and
//! ends at the unlock, the non-owning references `bpf_rbtree_first`,
//! `bpf_rbtree_root`, `bpf_rbtree_left`, `bpf_rbtree_right`,
//! `bpf_list_front` and `bpf_list_back` answer, and the `less` callbacks of
//! `bpf_rbtree_add`, inside which the kernel ends every lock and every
//! change of a tree.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/rbtree_fail.c`: `rbtree_api_nolock_add`,
//!   `rbtree_api_nolock_remove`, `rbtree_api_nolock_first`,
//!   `rbtree_api_remove_unadded_node`, `rbtree_api_remove_no_drop`,
//!   `rbtree_api_add_to_multiple_trees`,
//!   `rbtree_api_use_unchecked_remove_retval`,
//!   `rbtree_api_add_release_unlock_escape`,
//!   `rbtree_api_first_release_unlock_escape`,
//!   `rbtree_api_add_bad_cb_bad_fn_call_add`,
//!   `rbtree_api_add_bad_cb_bad_fn_call_remove`,
//!   `rbtree_api_add_bad_cb_bad_fn_call_first_unlock_after`,
//!   `rbtree_api_add_bad_cb_res_spin_unlock`,
//!   `rbtree_api_add_bad_cb_subprog_unlock`,
//!   `rbtree_api_add_cb_subprog_allowed`.
//! - `progs/linked_list_peek.c`: `list_peek`, `test_front_spinlock_true`,
//!   `test_back_spinlock_true`, `test_front_spinlock_false`,
//!   `test_back_spinlock_false`.
//! - `progs/rbtree_search.c`: `rbtree_search`, `test_root_spinlock_true`,
//!   `test_left_spinlock_true`, `test_right_spinlock_true`,
//!   `test_root_spinlock_false`, `test_left_spinlock_false`,
//!   `test_right_spinlock_false`.
//! - `progs/rbtree_search_kptr.c`: `rbtree_search_kptr`,
//!   `rbtree_search_kptr_ref`, `non_own_ref_kptr_xchg_no_lock`.
//!
//! The `struct node_data` of `progs/rbtree_fail.c` holds `key` 0, `data` 8
//! and `node` 16. A `less` callback, or a local function it calls, that
//! reaches a global of the program reads the globals of its block as
//! `static mut` items of the block.

use core::ptr;

use super::*;

/// `less` of `progs/rbtree_fail.c:21`: the `key` (0) of the `struct
/// node_data` each `node` field (16) sits in, compared as `long`.
#[inline(never)]
extern "C" fn less(a: *mut u8, b: *const u8) -> bool {
    let node_a = a.wrapping_sub(16);
    let node_b = b.wrapping_sub(16);
    load64(node_a, 0).cast_signed() < load64(node_b, 0).cast_signed()
}

/// `progs/rbtree_fail.c:32` to `:107`, the lock of `groot` (`glock`, at
/// offset 16 of `.data.A`): a new node added into `groot` outside the lock; a
/// node added under `glock`, then removed outside the lock; `bpf_rbtree_first`
/// outside the lock; and two new nodes, one added under `glock`, both removed
/// in the same region, the second outside the tree, each answer dropped past
/// its null check. `SEC("?tc")` with `__failure __msg("bpf_spin_lock at off=16
/// must be held for bpf_rb_root")` (three times) and `__retval(0)`: the
/// kernel ends the first three loads and loads the fourth.
const _: () = {
    #[inline(never)]
    fn rbtree_api_nolock_add(local_type_id: u64, groot: &mut [u8; 16]) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 1;
        }
        bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
        0
    }

    #[inline(never)]
    fn rbtree_api_nolock_remove(
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 1;
        }
        bpf_spin_lock(glock.as_mut_ptr());
        bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
        bpf_spin_unlock(glock.as_mut_ptr());
        bpf_rbtree_remove(groot.as_mut_ptr(), n.wrapping_add(16));
        0
    }

    #[inline(never)]
    fn rbtree_api_nolock_first(groot: &mut [u8; 16]) -> u64 {
        bpf_rbtree_first(groot.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn rbtree_api_remove_unadded_node(
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 1;
        }
        let m = bpf_obj_new(local_type_id);
        if m.is_null() {
            bpf_obj_drop(n);
            return 1;
        }
        bpf_spin_lock(glock.as_mut_ptr());
        bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
        let res_n = bpf_rbtree_remove(groot.as_mut_ptr(), n.wrapping_add(16));
        let res_m = bpf_rbtree_remove(groot.as_mut_ptr(), m.wrapping_add(16));
        bpf_spin_unlock(glock.as_mut_ptr());
        bpf_obj_drop(m);
        if !res_n.is_null() {
            bpf_obj_drop(res_n.wrapping_sub(16));
        }
        if !res_m.is_null() {
            bpf_obj_drop(res_m.wrapping_sub(16));
            return 2;
        }
        0
    }

    breaks!(
        rbtree_api_nolock_add,
        rbtree_api_nolock_remove,
        rbtree_api_nolock_first,
        => [LinuxSafe, XDP]
    );
    holds!(rbtree_api_remove_unadded_node => [LinuxSafe, XDP]);
};

/// `progs/rbtree_fail.c:109` to `:230`, the references the regions of
/// `glock` end: the node `bpf_rbtree_remove` answers for the first node,
/// kept past its null check up to `exit`; a new node added into
/// `groot` and then into `groot2` in one region; the answer of
/// `bpf_rbtree_remove` added back into `groot` in the next region with no
/// null check; a node added in one region and removed in the next; and the
/// first node read in one region and removed in the next. `SEC("?tc")` with
/// `__failure` and `__msg("Unreleased reference id=3
/// alloc_insn={{[0-9]+}}")`, `__msg("R2 expected pointer to allocated
/// object")`, `__msg("Possibly NULL pointer passed to trusted R2")` and
/// `__msg("bpf_rbtree_remove can only take non-owning or refcounted
/// bpf_rb_node pointer")` (twice): the kernel ends the five loads.
const _: () = {
    #[inline(never)]
    fn rbtree_api_remove_no_drop(
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        bpf_spin_lock(glock.as_mut_ptr());
        let res = bpf_rbtree_first(groot.as_mut_ptr());
        if res.is_null() {
            bpf_spin_unlock(glock.as_mut_ptr());
            return 1;
        }
        let res = bpf_rbtree_remove(groot.as_mut_ptr(), res);
        if !res.is_null() {
            let _n = res.wrapping_sub(16);
        }
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn rbtree_api_add_to_multiple_trees(
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
        groot2: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 1;
        }
        bpf_spin_lock(glock.as_mut_ptr());
        bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
        bpf_rbtree_add(groot2.as_mut_ptr(), n.wrapping_add(16), less);
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn rbtree_api_use_unchecked_remove_retval(
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        bpf_spin_lock(glock.as_mut_ptr());
        let res = bpf_rbtree_first(groot.as_mut_ptr());
        if res.is_null() {
            bpf_spin_unlock(glock.as_mut_ptr());
            return 1;
        }
        let res = bpf_rbtree_remove(groot.as_mut_ptr(), res);
        bpf_spin_unlock(glock.as_mut_ptr());
        bpf_spin_lock(glock.as_mut_ptr());
        bpf_rbtree_add(groot.as_mut_ptr(), res, less);
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn rbtree_api_add_release_unlock_escape(
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 1;
        }
        bpf_spin_lock(glock.as_mut_ptr());
        bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
        bpf_spin_unlock(glock.as_mut_ptr());
        bpf_spin_lock(glock.as_mut_ptr());
        bpf_rbtree_remove(groot.as_mut_ptr(), n.wrapping_add(16));
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn rbtree_api_first_release_unlock_escape(
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        bpf_spin_lock(glock.as_mut_ptr());
        let res = bpf_rbtree_first(groot.as_mut_ptr());
        if res.is_null() {
            bpf_spin_unlock(glock.as_mut_ptr());
            return 1;
        }
        let n = res.wrapping_sub(16);
        bpf_spin_unlock(glock.as_mut_ptr());
        bpf_spin_lock(glock.as_mut_ptr());
        bpf_rbtree_remove(groot.as_mut_ptr(), n.wrapping_add(16));
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    breaks!(
        rbtree_api_remove_no_drop,
        rbtree_api_add_to_multiple_trees,
        rbtree_api_use_unchecked_remove_retval,
        rbtree_api_add_release_unlock_escape,
        rbtree_api_first_release_unlock_escape,
        => [LinuxSafe, XDP]
    );
};

/// `progs/rbtree_fail.c:232` to `:386`, the `less` callbacks `add_with_cb`
/// hands to `bpf_rbtree_add`, which adds a new node into `groot` under
/// `glock`: a callback that adds its first node into `groot`; one that
/// removes it from `groot`; one that reads the first node of `groot` and
/// releases `glock`; one that releases `res_glock` (`.data.B`), which the
/// program takes inside `glock` around its own add; one that calls the local
/// function `rbtree_cb_nested_unlock`, which calls `rbtree_cb_unlock_relock`,
/// which releases and takes `glock` again; and one that calls the empty
/// local function `rbtree_cb_noop`. `SEC("?tc")` with `__failure` and
/// `__msg("R2 expected pointer to allocated object")`,
/// `__msg("rbtree_remove not allowed in rbtree cb")`, `__msg("can't
/// spin_{lock,unlock} in rbtree cb")`, `__msg("can't res_spin_{lock,unlock}
/// in rbtree cb")`, `__msg("can't spin_{lock,unlock} in rbtree cb")` and
/// `__success`: the kernel ends the first five loads and loads the sixth.
const _: () = {
    static mut GLOCK: [u8; 4] = [0; 4];
    static mut GROOT: [u8; 16] = [0; 16];
    static mut RES_GLOCK: [u8; 4] = [0; 4];

    #[allow(non_snake_case)]
    #[inline(never)]
    extern "C" fn less__bad_fn_call_add(a: *mut u8, b: *const u8) -> bool {
        let node_a = a.wrapping_sub(16);
        let node_b = b.wrapping_sub(16);
        bpf_rbtree_add((&raw mut GROOT).cast(), node_a.wrapping_add(16), less);
        load64(node_a, 0).cast_signed() < load64(node_b, 0).cast_signed()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    extern "C" fn less__bad_fn_call_remove(a: *mut u8, b: *const u8) -> bool {
        let node_a = a.wrapping_sub(16);
        let node_b = b.wrapping_sub(16);
        bpf_rbtree_remove((&raw mut GROOT).cast(), node_a.wrapping_add(16));
        load64(node_a, 0).cast_signed() < load64(node_b, 0).cast_signed()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    extern "C" fn less__bad_fn_call_first_unlock_after(
        a: *mut u8,
        b: *const u8,
    ) -> bool {
        let node_a = a.wrapping_sub(16);
        let node_b = b.wrapping_sub(16);
        bpf_rbtree_first((&raw mut GROOT).cast());
        bpf_spin_unlock((&raw mut GLOCK).cast());
        load64(node_a, 0).cast_signed() < load64(node_b, 0).cast_signed()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    extern "C" fn less__bad_res_spin_unlock(
        _a: *mut u8,
        _b: *const u8,
    ) -> bool {
        bpf_res_spin_unlock((&raw mut RES_GLOCK).cast());
        false
    }

    #[inline(never)]
    fn rbtree_cb_unlock_relock() {
        bpf_spin_unlock((&raw mut GLOCK).cast());
        bpf_spin_lock((&raw mut GLOCK).cast());
    }

    #[inline(never)]
    fn rbtree_cb_nested_unlock() {
        rbtree_cb_unlock_relock();
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    extern "C" fn less__bad_subprog_unlock(a: *mut u8, b: *const u8) -> bool {
        let node_a = a.wrapping_sub(16);
        let node_b = b.wrapping_sub(16);
        rbtree_cb_nested_unlock();
        load64(node_a, 0).cast_signed() < load64(node_b, 0).cast_signed()
    }

    #[inline(never)]
    fn rbtree_cb_noop() {}

    #[allow(non_snake_case)]
    #[inline(never)]
    extern "C" fn less__subprog_allowed(a: *mut u8, b: *const u8) -> bool {
        let node_a = a.wrapping_sub(16);
        let node_b = b.wrapping_sub(16);
        rbtree_cb_noop();
        load64(node_a, 0).cast_signed() < load64(node_b, 0).cast_signed()
    }

    /// `add_with_cb` of `progs/rbtree_fail.c:316`, an `__always_inline`
    /// function.
    #[inline(always)]
    fn add_with_cb(
        cb: extern "C" fn(*mut u8, *const u8) -> bool,
        local_type_id: u64,
    ) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 1;
        }
        bpf_spin_lock((&raw mut GLOCK).cast());
        bpf_rbtree_add((&raw mut GROOT).cast(), n.wrapping_add(16), cb);
        bpf_spin_unlock((&raw mut GLOCK).cast());
        0
    }

    #[inline(never)]
    fn rbtree_api_add_bad_cb_bad_fn_call_add(local_type_id: u64) -> u64 {
        add_with_cb(less__bad_fn_call_add, local_type_id)
    }

    #[inline(never)]
    fn rbtree_api_add_bad_cb_bad_fn_call_remove(local_type_id: u64) -> u64 {
        add_with_cb(less__bad_fn_call_remove, local_type_id)
    }

    #[inline(never)]
    fn rbtree_api_add_bad_cb_bad_fn_call_first_unlock_after(
        local_type_id: u64,
    ) -> u64 {
        add_with_cb(less__bad_fn_call_first_unlock_after, local_type_id)
    }

    #[inline(never)]
    fn rbtree_api_add_bad_cb_res_spin_unlock(local_type_id: u64) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 1;
        }
        bpf_spin_lock((&raw mut GLOCK).cast());
        if bpf_res_spin_lock((&raw mut RES_GLOCK).cast()) != 0 {
            bpf_spin_unlock((&raw mut GLOCK).cast());
            bpf_obj_drop(n);
            return 1;
        }
        bpf_rbtree_add(
            (&raw mut GROOT).cast(),
            n.wrapping_add(16),
            less__bad_res_spin_unlock,
        );
        bpf_res_spin_unlock((&raw mut RES_GLOCK).cast());
        bpf_spin_unlock((&raw mut GLOCK).cast());
        0
    }

    #[inline(never)]
    fn rbtree_api_add_bad_cb_subprog_unlock(local_type_id: u64) -> u64 {
        add_with_cb(less__bad_subprog_unlock, local_type_id)
    }

    #[inline(never)]
    fn rbtree_api_add_cb_subprog_allowed(local_type_id: u64) -> u64 {
        add_with_cb(less__subprog_allowed, local_type_id)
    }

    breaks!(
        rbtree_api_add_bad_cb_bad_fn_call_add,
        rbtree_api_add_bad_cb_bad_fn_call_remove,
        rbtree_api_add_bad_cb_bad_fn_call_first_unlock_after,
        rbtree_api_add_bad_cb_res_spin_unlock,
        rbtree_api_add_bad_cb_subprog_unlock,
        => [LinuxSafe, XDP]
    );
    holds!(rbtree_api_add_cb_subprog_allowed => [LinuxSafe, XDP]);
};

/// `progs/linked_list_peek.c:23` to `:111`, the peeks of `ghead` (the
/// `struct node_data` holds `l` 0 and `key` 24): `bpf_list_front` and
/// `bpf_list_back` of the empty list under `glock`, sixteen nodes whose
/// `key` takes `i`, from the global `zero` while `i < NR_NODES && can_loop`,
/// pushed to the back, then the `key` of the front (0) and of the back
/// (`NR_NODES - 1`) read under one region, each failing step returning its
/// `__LINE__`; and the four `TEST_FB` programs, which take
/// `bpf_list_front` or `bpf_list_back` inside and outside a region of `glock`
/// and call `bpf_jiffies64` where the answer stands non-null. `SEC("syscall")`
/// with `__retval(0)`, `__failure __msg("call bpf_list_{{(front|back).+}};
/// R0{{(_w)?}}=ptr_or_null_node_data(id={{[0-9]+}},non_own_ref")` (twice)
/// and `__failure __msg("bpf_spin_lock at off=0 must be held for
/// bpf_list_head")` (twice): the kernel loads the first program and ends the
/// other four, the first two for the helper call inside the region.
const _: () = {
    #[inline(never)]
    fn list_peek(
        glock: &mut [u8; 4],
        ghead: &mut [u8; 16],
        zero: &i32,
        local_type_id: u64,
        mut count: u64,
    ) -> u64 {
        let glock = glock.as_mut_ptr();
        let ghead = ghead.as_mut_ptr();
        bpf_spin_lock(glock);
        let l_n = bpf_list_front(ghead);
        bpf_spin_unlock(glock);
        if !l_n.is_null() {
            return 35;
        }
        bpf_spin_lock(glock);
        let l_n = bpf_list_back(ghead);
        bpf_spin_unlock(glock);
        if !l_n.is_null() {
            return 41;
        }
        let mut i = *zero;
        while i < 16 && !may_goto(&mut count) {
            let n = bpf_obj_new(local_type_id);
            if n.is_null() {
                return 46;
            }
            store32(n, 24, u64::from(i.cast_unsigned()));
            bpf_spin_lock(glock);
            bpf_list_push_back(ghead, n);
            bpf_spin_unlock(glock);
            i += 1;
        }
        bpf_spin_lock(glock);
        let err: u64 = 'done: {
            let l_n = bpf_list_front(ghead);
            if l_n.is_null() {
                break 'done 57;
            }
            let n = l_n;
            if low32(load32(n, 24)) != 0 {
                break 'done 63;
            }
            let l_n = bpf_list_back(ghead);
            if l_n.is_null() {
                break 'done 69;
            }
            let n = l_n;
            if low32(load32(n, 24)).cast_signed() != 16 - 1 {
                break 'done 75;
            }
            0
        };
        bpf_spin_unlock(glock);
        err
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro test_fb($($name:ident: $op:ident, $dolock:literal;)+) {
        $(
            #[inline(never)]
            fn $name(glock: &mut [u8; 4], ghead: &mut [u8; 16]) -> u64 {
                let mut jiffies: u64 = 0;
                if $dolock {
                    bpf_spin_lock(glock.as_mut_ptr());
                }
                let l_n = $op(ghead.as_mut_ptr());
                if !l_n.is_null() {
                    jiffies = bpf_jiffies64();
                }
                if $dolock {
                    bpf_spin_unlock(glock.as_mut_ptr());
                }
                u64::from(jiffies != 0)
            }
        )+
    }

    test_fb!(
        test_front_spinlock_true: bpf_list_front, true;
        test_back_spinlock_true: bpf_list_back, true;
        test_front_spinlock_false: bpf_list_front, false;
        test_back_spinlock_false: bpf_list_back, false;
    );

    holds!(list_peek => [LinuxSafe, XDP]);
    breaks!(
        test_front_spinlock_true,
        test_back_spinlock_true,
        test_front_spinlock_false,
        test_back_spinlock_false,
        => [LinuxSafe, XDP]
    );
};

/// `progs/rbtree_search.c:29` to `:203`, the walks of `groot0` and
/// `groot1` (the `struct node_data` holds `ref` 0, `r0` 8, `r1` 40, `key0` 72
/// and `key1` 76, each tree ordered by `less0` or `less1` on its key as
/// `int`): sixteen nodes, from the global `zero` while `i < NR_NODES &&
/// can_loop`, each refcounted and added into both trees under their locks;
/// then a walk from `bpf_rbtree_root(&groot0)` through `bpf_rbtree_left` and
/// `bpf_rbtree_right` to the key `NR_NODES / 2` while `can_loop`, the nodes
/// passed kept in `gc_ns`, removed in the same region and dropped past it,
/// and the node found refcounted and removed from `groot1`, each failing
/// step returning its `__LINE__`; and the `TEST_ROOT` and `TEST_LR`
/// programs, which take `bpf_rbtree_root`, or `bpf_rbtree_left` or
/// `bpf_rbtree_right` of a refcounted root, inside and outside a region of
/// `glock0` and call `bpf_jiffies64` where the answer stands non-null.
/// `SEC("syscall")` with `__retval(0)`, `__failure __msg("call
/// bpf_rbtree_root{{.+}};
/// R0{{(_w)?}}=rcu_ptr_or_null_node_data(id={{[0-9]+}},non_own_ref")`,
/// `__failure __msg("call bpf_rbtree_{{(left|right).+}};
/// R0{{(_w)?}}=rcu_ptr_or_null_node_data(id={{[0-9]+}},non_own_ref")`
/// (twice) and `__failure __msg("bpf_spin_lock at off=0 must be held for
/// bpf_rb_root")` (three times): the kernel loads the first program and ends
/// the other six, the first three for the helper call inside the region.
const _: () = {
    #[inline(never)]
    extern "C" fn less0(a: *mut u8, b: *const u8) -> bool {
        let node_a = a.wrapping_sub(8);
        let node_b = b.wrapping_sub(8);
        low32(load32(node_a, 72)).cast_signed()
            < low32(load32(node_b, 72)).cast_signed()
    }

    #[inline(never)]
    extern "C" fn less1(a: *mut u8, b: *const u8) -> bool {
        let node_a = a.wrapping_sub(40);
        let node_b = b.wrapping_sub(40);
        low32(load32(node_a, 76)).cast_signed()
            < low32(load32(node_b, 76)).cast_signed()
    }

    #[inline(never)]
    fn rbtree_search(
        glock0: &mut [u8; 4],
        groot0: &mut [u8; 16],
        glock1: &mut [u8; 4],
        groot1: &mut [u8; 16],
        zero: &i32,
        local_type_id: u64,
        mut count: u64,
    ) -> u64 {
        let glock0 = glock0.as_mut_ptr();
        let groot0 = groot0.as_mut_ptr();
        let glock1 = glock1.as_mut_ptr();
        let groot1 = groot1.as_mut_ptr();
        let mut gc_ns: [*mut u8; 16] = [ptr::null_mut(); 16];
        let lookup_key: i64 = 16 / 2;
        let mut nr_gc: usize = 0;
        let mut i = *zero;
        while i < 16 && !may_goto(&mut count) {
            let n = bpf_obj_new(local_type_id);
            if n.is_null() {
                return 63;
            }
            let m = bpf_refcount_acquire(n);
            store32(n, 72, u64::from(i.cast_unsigned()));
            store32(m, 76, u64::from(i.cast_unsigned()));
            bpf_spin_lock(glock0);
            bpf_rbtree_add(groot0, n.wrapping_add(8), less0);
            bpf_spin_unlock(glock0);
            bpf_spin_lock(glock1);
            bpf_rbtree_add(groot1, m.wrapping_add(40), less1);
            bpf_spin_unlock(glock1);
            i += 1;
        }
        let mut n = ptr::null_mut::<u8>();
        bpf_spin_lock(glock0);
        let mut rb_n = bpf_rbtree_root(groot0);
        while !may_goto(&mut count) {
            if rb_n.is_null() {
                bpf_spin_unlock(glock0);
                return 85;
            }
            n = rb_n.wrapping_sub(8);
            let key0 = i64::from(low32(load32(n, 72)).cast_signed());
            if lookup_key == key0 {
                break;
            }
            if nr_gc < 16 {
                gc_ns[nr_gc] = rb_n;
                nr_gc += 1;
            }
            rb_n = if lookup_key < key0 {
                bpf_rbtree_left(groot0, rb_n)
            } else {
                bpf_rbtree_right(groot0, rb_n)
            };
        }
        if n.is_null()
            || lookup_key != i64::from(low32(load32(n, 72)).cast_signed())
        {
            bpf_spin_unlock(glock0);
            return 101;
        }
        for slot in &mut gc_ns[..nr_gc] {
            let rb_n = *slot;
            *slot = bpf_rbtree_remove(groot0, rb_n);
        }
        let m = bpf_refcount_acquire(n);
        bpf_spin_unlock(glock0);
        for &rb_n in &gc_ns[..nr_gc] {
            if !rb_n.is_null() {
                let n = rb_n.wrapping_sub(8);
                bpf_obj_drop(n);
            }
        }
        if m.is_null() {
            return 121;
        }
        bpf_spin_lock(glock1);
        let rb_m = bpf_rbtree_remove(groot1, m.wrapping_add(40));
        bpf_spin_unlock(glock1);
        bpf_obj_drop(m);
        if rb_m.is_null() {
            return 128;
        }
        bpf_obj_drop(rb_m.wrapping_sub(40));
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro test_root($($name:ident: $dolock:literal;)+) {
        $(
            #[inline(never)]
            fn $name(glock0: &mut [u8; 4], groot0: &mut [u8; 16]) -> u64 {
                let mut jiffies: u64 = 0;
                if $dolock {
                    bpf_spin_lock(glock0.as_mut_ptr());
                }
                let rb_n = bpf_rbtree_root(groot0.as_mut_ptr());
                if !rb_n.is_null() {
                    jiffies = bpf_jiffies64();
                }
                if $dolock {
                    bpf_spin_unlock(glock0.as_mut_ptr());
                }
                u64::from(jiffies != 0)
            }
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro test_lr($($name:ident: $op:ident, $dolock:literal;)+) {
        $(
            #[inline(never)]
            fn $name(glock0: &mut [u8; 4], groot0: &mut [u8; 16]) -> u64 {
                let glock0 = glock0.as_mut_ptr();
                let groot0 = groot0.as_mut_ptr();
                let mut jiffies: u64 = 0;
                bpf_spin_lock(glock0);
                let rb_n = bpf_rbtree_root(groot0);
                if rb_n.is_null() {
                    bpf_spin_unlock(glock0);
                    return 1;
                }
                let n = rb_n.wrapping_sub(8);
                let n = bpf_refcount_acquire(n);
                bpf_spin_unlock(glock0);
                if n.is_null() {
                    return 1;
                }
                if $dolock {
                    bpf_spin_lock(glock0);
                }
                let rb_n = $op(groot0, n.wrapping_add(8));
                if !rb_n.is_null() {
                    jiffies = bpf_jiffies64();
                }
                if $dolock {
                    bpf_spin_unlock(glock0);
                }
                u64::from(jiffies != 0)
            }
        )+
    }

    test_root!(
        test_root_spinlock_true: true;
        test_root_spinlock_false: false;
    );

    test_lr!(
        test_left_spinlock_true: bpf_rbtree_left, true;
        test_right_spinlock_true: bpf_rbtree_right, true;
        test_left_spinlock_false: bpf_rbtree_left, false;
        test_right_spinlock_false: bpf_rbtree_right, false;
    );

    holds!(rbtree_search => [LinuxSafe, XDP]);
    breaks!(
        test_root_spinlock_true,
        test_left_spinlock_true,
        test_right_spinlock_true,
        test_root_spinlock_false,
        test_left_spinlock_false,
        test_right_spinlock_false,
        => [LinuxSafe, XDP]
    );
};

/// `progs/rbtree_search_kptr.c:36` to `:287`, the kptrs of tree nodes: in
/// `struct tree_node` (`node` 0, `key` 32 as `u64`, the `struct node_data
/// __kptr *node_data` 40) and in `struct tree_node_ref` (`ref` 0, `node` 8,
/// `key` 40, `node_data` 48), each `struct node_data` holding `data` 0 as
/// `int`; sixteen nodes while `i < NR_NODES && can_loop`, each with a new
/// `node_data` swapped in and added into `root` (or refcounted, added into
/// `root_r` and the extra reference dropped); then a walk from
/// `bpf_rbtree_root` through `bpf_rbtree_left` and `bpf_rbtree_right` to the
/// key `NR_NODES / 2` under the lock, swapping each `node_data` out, reading
/// it and swapping it back; then the removal of every node through
/// `bpf_rbtree_first` and `bpf_rbtree_remove` while `can_loop`, each
/// `node_data` swapped out and dropped with its node, each failing step
/// returning its `__LINE__`; and the first node of `root` read under `lock`,
/// the lock released, then its `node_data` swapped out, read and swapped
/// back. `SEC("syscall")` with `__retval(0)` (twice) and `__failure
/// __msg("R1 type=scalar expected=map_value, ptr_, ptr_")`: the kernel loads
/// the first two programs and ends the third.
const _: () = {
    #[inline(never)]
    extern "C" fn less(a: *mut u8, b: *const u8) -> bool {
        let node_a = a;
        let node_b = b;
        load64(node_a, 32) < load64(node_b, 32)
    }

    #[inline(never)]
    extern "C" fn less_r(a: *mut u8, b: *const u8) -> bool {
        let node_a = a.wrapping_sub(8);
        let node_b = b.wrapping_sub(8);
        load64(node_a, 40) < load64(node_b, 40)
    }

    #[inline(never)]
    fn rbtree_search_kptr(
        root: &mut [u8; 16],
        lock: &mut [u8; 4],
        tree_node_id: u64,
        node_data_id: u64,
        mut count: u64,
    ) -> u64 {
        let root = root.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let lookup_key: i32 = 16 / 2;
        let lookup_data: i32 = 16 / 2;
        let ret: u64;
        let mut i: i32 = 0;
        while i < 16 && !may_goto(&mut count) {
            let tnode = bpf_obj_new(tree_node_id);
            if tnode.is_null() {
                return 60;
            }
            let node_data = bpf_obj_new(node_data_id);
            if node_data.is_null() {
                bpf_obj_drop(tnode);
                return 65;
            }
            store64(tnode, 32, i64::from(i).cast_unsigned());
            store32(node_data, 0, u64::from(i.cast_unsigned()));
            let node_data = bpf_kptr_xchg(tnode.wrapping_add(40), node_data);
            if !node_data.is_null() {
                bpf_obj_drop(node_data);
            }
            bpf_spin_lock(lock);
            bpf_rbtree_add(root, tnode, less);
            bpf_spin_unlock(lock);
            i += 1;
        }
        bpf_spin_lock(lock);
        'fail: {
            let mut rb_n = bpf_rbtree_root(root);
            while !rb_n.is_null() && !may_goto(&mut count) {
                let tnode = rb_n;
                let node_data =
                    bpf_kptr_xchg(tnode.wrapping_add(40), ptr::null_mut());
                if node_data.is_null() {
                    ret = 86;
                    break 'fail;
                }
                let data = low32(load32(node_data, 0)).cast_signed();
                let node_data =
                    bpf_kptr_xchg(tnode.wrapping_add(40), node_data);
                if !node_data.is_null() {
                    bpf_spin_unlock(lock);
                    bpf_obj_drop(node_data);
                    return 95;
                }
                let key = load64(tnode, 32);
                if i64::from(lookup_key).cast_unsigned() == key {
                    if data == lookup_data {
                        break;
                    }
                    ret = 102;
                    break 'fail;
                }
                rb_n = if i64::from(lookup_key).cast_unsigned() < key {
                    bpf_rbtree_left(root, rb_n)
                } else {
                    bpf_rbtree_right(root, rb_n)
                };
            }
            bpf_spin_unlock(lock);
            while !may_goto(&mut count) {
                bpf_spin_lock(lock);
                let rb_n = bpf_rbtree_first(root);
                if rb_n.is_null() {
                    bpf_spin_unlock(lock);
                    return 0;
                }
                let rb_n = bpf_rbtree_remove(root, rb_n);
                if rb_n.is_null() {
                    ret = 123;
                    break 'fail;
                }
                bpf_spin_unlock(lock);
                let tnode = rb_n;
                let node_data =
                    bpf_kptr_xchg(tnode.wrapping_add(40), ptr::null_mut());
                if !node_data.is_null() {
                    bpf_obj_drop(node_data);
                }
                bpf_obj_drop(tnode);
            }
            return 0;
        }
        bpf_spin_unlock(lock);
        ret
    }

    #[inline(never)]
    fn rbtree_search_kptr_ref(
        root_r: &mut [u8; 16],
        lock_r: &mut [u8; 4],
        tree_node_ref_id: u64,
        node_data_id: u64,
        mut count: u64,
    ) -> u64 {
        let root_r = root_r.as_mut_ptr();
        let lock_r = lock_r.as_mut_ptr();
        let lookup_key: i32 = 16 / 2;
        let lookup_data: i32 = 16 / 2;
        let ret: u64;
        let mut i: i32 = 0;
        while i < 16 && !may_goto(&mut count) {
            let tnode_r = bpf_obj_new(tree_node_ref_id);
            if tnode_r.is_null() {
                return 167;
            }
            let node_data = bpf_obj_new(node_data_id);
            if node_data.is_null() {
                bpf_obj_drop(tnode_r);
                return 172;
            }
            store64(tnode_r, 40, i64::from(i).cast_unsigned());
            store32(node_data, 0, u64::from(i.cast_unsigned()));
            let node_data = bpf_kptr_xchg(tnode_r.wrapping_add(48), node_data);
            if !node_data.is_null() {
                bpf_obj_drop(node_data);
            }
            let tnode_m = bpf_refcount_acquire(tnode_r);
            if tnode_m.is_null() {
                return 185;
            }
            bpf_spin_lock(lock_r);
            bpf_rbtree_add(root_r, tnode_r.wrapping_add(8), less_r);
            bpf_spin_unlock(lock_r);
            bpf_obj_drop(tnode_m);
            i += 1;
        }
        bpf_spin_lock(lock_r);
        'fail: {
            let mut rb_n = bpf_rbtree_root(root_r);
            while !rb_n.is_null() && !may_goto(&mut count) {
                let tnode_r = rb_n.wrapping_sub(8);
                let node_data =
                    bpf_kptr_xchg(tnode_r.wrapping_add(48), ptr::null_mut());
                if node_data.is_null() {
                    ret = 200;
                    break 'fail;
                }
                let data = low32(load32(node_data, 0)).cast_signed();
                let node_data =
                    bpf_kptr_xchg(tnode_r.wrapping_add(48), node_data);
                if !node_data.is_null() {
                    bpf_spin_unlock(lock_r);
                    bpf_obj_drop(node_data);
                    return 209;
                }
                let key = load64(tnode_r, 40);
                if i64::from(lookup_key).cast_unsigned() == key {
                    if data == lookup_data {
                        break;
                    }
                    ret = 216;
                    break 'fail;
                }
                rb_n = if i64::from(lookup_key).cast_unsigned() < key {
                    bpf_rbtree_left(root_r, rb_n)
                } else {
                    bpf_rbtree_right(root_r, rb_n)
                };
            }
            bpf_spin_unlock(lock_r);
            while !may_goto(&mut count) {
                bpf_spin_lock(lock_r);
                let rb_n = bpf_rbtree_first(root_r);
                if rb_n.is_null() {
                    bpf_spin_unlock(lock_r);
                    return 0;
                }
                let rb_n = bpf_rbtree_remove(root_r, rb_n);
                if rb_n.is_null() {
                    ret = 237;
                    break 'fail;
                }
                bpf_spin_unlock(lock_r);
                let tnode_r = rb_n.wrapping_sub(8);
                let node_data =
                    bpf_kptr_xchg(tnode_r.wrapping_add(48), ptr::null_mut());
                if !node_data.is_null() {
                    bpf_obj_drop(node_data);
                }
                bpf_obj_drop(tnode_r);
            }
            return 0;
        }
        bpf_spin_unlock(lock_r);
        ret
    }

    #[inline(never)]
    fn non_own_ref_kptr_xchg_no_lock(
        root: &mut [u8; 16],
        lock: &mut [u8; 4],
    ) -> u64 {
        bpf_spin_lock(lock.as_mut_ptr());
        let rb_n = bpf_rbtree_first(root.as_mut_ptr());
        if rb_n.is_null() {
            bpf_spin_unlock(lock.as_mut_ptr());
            return 270;
        }
        bpf_spin_unlock(lock.as_mut_ptr());
        let tnode = rb_n;
        let node_data = bpf_kptr_xchg(tnode.wrapping_add(40), ptr::null_mut());
        if node_data.is_null() {
            return 277;
        }
        let data = low32(load32(node_data, 0)).cast_signed();
        if data < 0 {
            return 281;
        }
        let node_data = bpf_kptr_xchg(tnode.wrapping_add(40), node_data);
        if !node_data.is_null() {
            return 285;
        }
        0
    }

    holds!(rbtree_search_kptr, rbtree_search_kptr_ref, => [LinuxSafe, XDP]);
    breaks!(non_own_ref_kptr_xchg_no_lock => [LinuxSafe, XDP]);
};
