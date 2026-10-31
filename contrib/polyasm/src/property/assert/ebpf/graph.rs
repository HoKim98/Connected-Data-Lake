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
//! - `progs/linked_list_fail.c`, with the verdicts and log lines of the
//!   `linked_list_fail_tests` table of `prog_tests/linked_list.c`: the 16
//!   `*_missing_lock_*` programs (`kptr`, `global`, `map`, `inner_map` for
//!   `push_front`, `push_back`, `pop_front`, `pop_back`), the 64
//!   `*_incorrect_lock_*` programs (`kptr_kptr` to `inner_map_map` for the same
//!   four operations), `map_compat_kprobe`, `map_compat_kretprobe`,
//!   `map_compat_tp`, `map_compat_perf`, `map_compat_raw_tp`,
//!   `map_compat_raw_tp_w`, `obj_type_id_oor`, `obj_new_no_composite`,
//!   `obj_new_no_struct`, `obj_new_flex_array`, `obj_drop_non_zero_off`,
//!   `new_null_ret`, `obj_new_acq`, `use_after_drop`, `ptr_walk_scalar`,
//!   `direct_read_lock`, `direct_write_lock`, `direct_read_head`,
//!   `direct_write_head`, `direct_read_node`, `direct_write_node`,
//!   `use_after_unlock_push_front`, `use_after_unlock_push_back`,
//!   `double_push_front`, `double_push_back`, `no_node_value_type`,
//!   `incorrect_value_type`, `incorrect_node_var_off`, `incorrect_node_off1`,
//!   `incorrect_node_off2`, `no_head_type`, `incorrect_head_var_off1`,
//!   `incorrect_head_var_off2`, `incorrect_head_off1`, `incorrect_head_off2`,
//!   `pop_front_off`, `pop_back_off`.
//! - `progs/linked_list.c`, with the verdict `prog_tests/linked_list.c` states
//!   on `linked_list__open_and_load`: `clear_map_list`, `clear_inner_map_list`,
//!   `clear_global_list`, `clear_global_nested_list`,
//!   `clear_global_array_list`, `map_list_push_pop`, `inner_map_list_push_pop`,
//!   `global_list_push_pop`, `global_list_push_pop_nested`,
//!   `global_list_array_push_pop`, `map_list_push_pop_multiple`,
//!   `inner_map_list_push_pop_multiple`, `global_list_push_pop_multiple`,
//!   `map_list_in_list`, `inner_map_list_in_list`, `global_list_in_list`.
//! - `progs/rbtree.c`, with the verdict `prog_tests/rbtree.c` states on
//!   `rbtree__open_and_load`: `rbtree_add_nodes`, `rbtree_add_nodes_nested`,
//!   `rbtree_add_and_remove`, `rbtree_add_and_remove_array`,
//!   `rbtree_first_and_remove`, `rbtree_api_release_aliasing`.
//! - `progs/rbtree_btf_fail__wrong_node_type.c` and
//!   `progs/rbtree_btf_fail__add_wrong_type.c`, with the verdicts
//!   `prog_tests/rbtree.c` states on their `__open_and_load`:
//!   `rbtree_api_add__wrong_node_type`, `rbtree_api_add__add_wrong_type`.
//!
//! The `struct node_data` of `progs/rbtree_fail.c` holds `key` 0, `data` 8
//! and `node` 16. The `progs/linked_list.h` types hold: `struct bar` (32
//! bytes) `node` 0 and `data` 24; `struct foo` (72 bytes) `node` 0, `head`
//! 24 (`__contains(bar, node)`), `lock` 40, `data` 44 and `node2` 48; and
//! `struct map_value` (24 bytes) `lock` 0, `data` 4 and `head` 8
//! (`__contains(foo, node2)`), the value of `array_map` and of the inner map
//! of `map_of_maps`; `glock` and `ghead` share `.bss.A` (`ghead` 0, `glock`
//! 16) and `glock2` stands in `.bss.B`. A `less` callback, or a local
//! function it calls, that reaches a global of the program reads the globals
//! of its block as `static mut` items of the block.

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
    fn rbtree_api_nolock_add(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        groot: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 1;
        }
        raw::bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
        0
    }

    #[inline(never)]
    fn rbtree_api_nolock_remove(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 1;
        }
        bpf_spin_lock(glock.as_mut_ptr());
        raw::bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
        bpf_spin_unlock(glock.as_mut_ptr());
        raw::bpf_rbtree_remove(groot.as_mut_ptr(), n.wrapping_add(16))
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        0
    }

    #[inline(never)]
    fn rbtree_api_nolock_first(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        groot: &mut [u8; 16],
    ) -> u64 {
        raw::bpf_rbtree_first(groot.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn rbtree_api_remove_unadded_node(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 1;
        }
        let m = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if m.is_null() {
            bpf_obj_drop(Referenced::from_raw(n.cast()));
            return 1;
        }
        bpf_spin_lock(glock.as_mut_ptr());
        raw::bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
        let res_n =
            raw::bpf_rbtree_remove(groot.as_mut_ptr(), n.wrapping_add(16))
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>();
        let res_m =
            raw::bpf_rbtree_remove(groot.as_mut_ptr(), m.wrapping_add(16))
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>();
        bpf_spin_unlock(glock.as_mut_ptr());
        bpf_obj_drop(Referenced::from_raw(m.cast()));
        if !res_n.is_null() {
            bpf_obj_drop(Referenced::from_raw(res_n.wrapping_sub(16).cast()));
        }
        if !res_m.is_null() {
            bpf_obj_drop(Referenced::from_raw(res_m.wrapping_sub(16).cast()));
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
    pending!(rbtree_api_remove_unadded_node => [LinuxSafe, XDP]);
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
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        bpf_spin_lock(glock.as_mut_ptr());
        let res = raw::bpf_rbtree_first(groot.as_mut_ptr());
        if res.is_null() {
            bpf_spin_unlock(glock.as_mut_ptr());
            return 1;
        }
        let res = raw::bpf_rbtree_remove(groot.as_mut_ptr(), res)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if !res.is_null() {
            let _n = res.wrapping_sub(16);
        }
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn rbtree_api_add_to_multiple_trees(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
        groot2: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 1;
        }
        bpf_spin_lock(glock.as_mut_ptr());
        raw::bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
        raw::bpf_rbtree_add(groot2.as_mut_ptr(), n.wrapping_add(16), less);
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn rbtree_api_use_unchecked_remove_retval(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        bpf_spin_lock(glock.as_mut_ptr());
        let res = raw::bpf_rbtree_first(groot.as_mut_ptr());
        if res.is_null() {
            bpf_spin_unlock(glock.as_mut_ptr());
            return 1;
        }
        let res = raw::bpf_rbtree_remove(groot.as_mut_ptr(), res)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        bpf_spin_unlock(glock.as_mut_ptr());
        bpf_spin_lock(glock.as_mut_ptr());
        raw::bpf_rbtree_add(groot.as_mut_ptr(), res, less);
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn rbtree_api_add_release_unlock_escape(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 1;
        }
        bpf_spin_lock(glock.as_mut_ptr());
        raw::bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
        bpf_spin_unlock(glock.as_mut_ptr());
        bpf_spin_lock(glock.as_mut_ptr());
        raw::bpf_rbtree_remove(groot.as_mut_ptr(), n.wrapping_add(16))
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn rbtree_api_first_release_unlock_escape(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        bpf_spin_lock(glock.as_mut_ptr());
        let res = raw::bpf_rbtree_first(groot.as_mut_ptr());
        if res.is_null() {
            bpf_spin_unlock(glock.as_mut_ptr());
            return 1;
        }
        let n = res.wrapping_sub(16);
        bpf_spin_unlock(glock.as_mut_ptr());
        bpf_spin_lock(glock.as_mut_ptr());
        raw::bpf_rbtree_remove(groot.as_mut_ptr(), n.wrapping_add(16))
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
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
        raw::bpf_rbtree_add(
            (&raw mut GROOT).cast(),
            node_a.wrapping_add(16),
            less,
        );
        load64(node_a, 0).cast_signed() < load64(node_b, 0).cast_signed()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    extern "C" fn less__bad_fn_call_remove(a: *mut u8, b: *const u8) -> bool {
        let node_a = a.wrapping_sub(16);
        let node_b = b.wrapping_sub(16);
        raw::bpf_rbtree_remove(
            (&raw mut GROOT).cast(),
            node_a.wrapping_add(16),
        )
        .map_or(ptr::null_mut(), Referenced::into_raw)
        .cast::<u8>();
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
        raw::bpf_rbtree_first((&raw mut GROOT).cast());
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
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 1;
        }
        bpf_spin_lock((&raw mut GLOCK).cast());
        raw::bpf_rbtree_add((&raw mut GROOT).cast(), n.wrapping_add(16), cb);
        bpf_spin_unlock((&raw mut GLOCK).cast());
        0
    }

    #[inline(never)]
    fn rbtree_api_add_bad_cb_bad_fn_call_add(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        add_with_cb(less__bad_fn_call_add, local_type_id)
    }

    #[inline(never)]
    fn rbtree_api_add_bad_cb_bad_fn_call_remove(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        add_with_cb(less__bad_fn_call_remove, local_type_id)
    }

    #[inline(never)]
    fn rbtree_api_add_bad_cb_bad_fn_call_first_unlock_after(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        add_with_cb(less__bad_fn_call_first_unlock_after, local_type_id)
    }

    #[inline(never)]
    fn rbtree_api_add_bad_cb_res_spin_unlock(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 1;
        }
        bpf_spin_lock((&raw mut GLOCK).cast());
        if low32(bpf_res_spin_lock((&raw mut RES_GLOCK).cast())).cast_signed()
            != 0
        {
            bpf_spin_unlock((&raw mut GLOCK).cast());
            bpf_obj_drop(Referenced::from_raw(n.cast()));
            return 1;
        }
        raw::bpf_rbtree_add(
            (&raw mut GROOT).cast(),
            n.wrapping_add(16),
            less__bad_res_spin_unlock,
        );
        bpf_res_spin_unlock((&raw mut RES_GLOCK).cast());
        bpf_spin_unlock((&raw mut GLOCK).cast());
        0
    }

    #[inline(never)]
    fn rbtree_api_add_bad_cb_subprog_unlock(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        add_with_cb(less__bad_subprog_unlock, local_type_id)
    }

    #[inline(never)]
    fn rbtree_api_add_cb_subprog_allowed(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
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
    pending!(rbtree_api_add_cb_subprog_allowed => [LinuxSafe, XDP]);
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
    /// `struct node_data` (`progs/linked_list_peek.c`, 32 bytes): `l` 0,
    /// `key` 24.
    #[repr(C)]
    struct NodeData {
        l: BpfListNode,
        key: i32,
    }

    /// The head of a list of `struct node_data` linked through `l`
    /// (`__contains(node_data, l)`).
    type Head = BpfListHead<NodeData, { core::mem::offset_of!(NodeData, l) }>;

    #[inline(never)]
    fn list_peek(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        glock: &mut [u8; 4],
        ghead: &mut Head,
        zero: &i32,
        local_type_id: u64,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let glock = glock.as_mut_ptr();
        let ghead = ptr::from_mut(ghead);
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
            let Some(n) = bpf_obj_new(local_type_id) else {
                return 46;
            };
            let n = n.cast::<NodeData>();
            store32(
                n.as_ptr().cast_mut().cast(),
                24,
                u64::from(i.cast_unsigned()),
            );
            bpf_spin_lock(glock);
            bpf_list_push_back(ghead, n);
            bpf_spin_unlock(glock);
            i += 1;
        }
        bpf_spin_lock(glock);
        let err: u64 = 'done: {
            let n = bpf_list_front(ghead);
            if n.is_null() {
                break 'done 57;
            }
            if low32(load32(n.cast::<u8>(), 24)) != 0 {
                break 'done 63;
            }
            let n = bpf_list_back(ghead);
            if n.is_null() {
                break 'done 69;
            }
            if low32(load32(n.cast::<u8>(), 24)).cast_signed() != 16 - 1 {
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
            fn $name(
                _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
                glock: &mut [u8; 4],
                ghead: &mut Head,
            ) -> u64 {
                sleepable();
                let mut jiffies: u64 = 0;
                if $dolock {
                    bpf_spin_lock(glock.as_mut_ptr());
                }
                let l_n = $op(ptr::from_mut(ghead));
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

    pending!(list_peek => [LinuxSafe, XDP]);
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
    /// `struct node_data` (`progs/rbtree_search.c:9`, 80 bytes): `ref` 0,
    /// `r0` 8, `r1` 40, `key0` 72 and `key1` 76.
    #[repr(C)]
    struct NodeData {
        r#ref: BpfRefcount,
        r0: BpfRbNode,
        r1: BpfRbNode,
        key0: i32,
        key1: i32,
    }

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
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        glock0: &mut [u8; 4],
        groot0: &mut [u8; 16],
        glock1: &mut [u8; 4],
        groot1: &mut [u8; 16],
        zero: &i32,
        local_type_id: u64,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let glock0 = glock0.as_mut_ptr();
        let groot0 = groot0.as_mut_ptr();
        let glock1 = glock1.as_mut_ptr();
        let groot1 = groot1.as_mut_ptr();
        let mut gc_ns: [*mut u8; 16] = [ptr::null_mut(); 16];
        let lookup_key: i64 = 16 / 2;
        let mut nr_gc: usize = 0;
        let mut i = *zero;
        while i < 16 && !may_goto(&mut count) {
            let Some(n) = bpf_obj_new(local_type_id) else {
                return 63;
            };
            let n = n.cast::<NodeData>();
            let m = bpf_refcount_acquire(n.as_ptr().cast_mut().cast())
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>();
            store32(
                n.as_ptr().cast_mut().cast(),
                72,
                u64::from(i.cast_unsigned()),
            );
            store32(m, 76, u64::from(i.cast_unsigned()));
            bpf_spin_lock(glock0);
            let root0 =
                groot0.cast::<BpfRbRoot<
                    NodeData,
                    { core::mem::offset_of!(NodeData, r0) },
                >>();
            bpf_rbtree_add(root0, n, less0);
            bpf_spin_unlock(glock0);
            bpf_spin_lock(glock1);
            raw::bpf_rbtree_add(groot1, m.wrapping_add(40), less1);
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
            *slot = raw::bpf_rbtree_remove(groot0, rb_n)
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>();
        }
        let m = bpf_refcount_acquire(n)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        bpf_spin_unlock(glock0);
        for &rb_n in &gc_ns[..nr_gc] {
            if !rb_n.is_null() {
                let n = rb_n.wrapping_sub(8);
                bpf_obj_drop(Referenced::from_raw(n.cast()));
            }
        }
        if m.is_null() {
            return 121;
        }
        bpf_spin_lock(glock1);
        let rb_m = raw::bpf_rbtree_remove(groot1, m.wrapping_add(40))
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        bpf_spin_unlock(glock1);
        bpf_obj_drop(Referenced::from_raw(m.cast()));
        if rb_m.is_null() {
            return 128;
        }
        bpf_obj_drop(Referenced::from_raw(rb_m.wrapping_sub(40).cast()));
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro test_root($($name:ident: $dolock:literal;)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
                glock0: &mut [u8; 4],
                groot0: &mut [u8; 16],
            ) -> u64 {
                sleepable();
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
            fn $name(
                _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
                glock0: &mut [u8; 4],
                groot0: &mut [u8; 16],
            ) -> u64 {
                sleepable();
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
                let n = bpf_refcount_acquire(n)
.map_or(ptr::null_mut(), Referenced::into_raw)
.cast::<u8>();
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

    pending!(rbtree_search => [LinuxSafe, XDP]);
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
    /// `struct node_data` (`progs/rbtree_search_kptr.c:11`, 4 bytes): `data`
    /// 0.
    #[repr(C)]
    struct NodeData {
        data: i32,
    }

    /// `struct tree_node` (`progs/rbtree_search_kptr.c:15`, 48 bytes): `node`
    /// 0, `key` 32 and the kptr `node_data` 40.
    #[repr(C)]
    struct TreeNode {
        node: BpfRbNode,
        key: u64,
        node_data: Kptr<NodeData>,
    }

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
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        root: &mut [u8; 16],
        lock: &mut [u8; 4],
        tree_node_id: u64,
        node_data_id: u64,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let root = root.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let lookup_key: i32 = 16 / 2;
        let lookup_data: i32 = 16 / 2;
        let ret: u64;
        let mut i: i32 = 0;
        while i < 16 && !may_goto(&mut count) {
            let Some(tnode) = bpf_obj_new(tree_node_id) else {
                return 60;
            };
            let tnode = tnode.cast::<TreeNode>();
            let Some(node_data) = bpf_obj_new(node_data_id) else {
                bpf_obj_drop(tnode.cast());
                return 65;
            };
            let node_data = node_data.cast::<NodeData>();
            store64(
                tnode.as_ptr().cast_mut().cast(),
                32,
                i64::from(i).cast_unsigned(),
            );
            store32(
                node_data.as_ptr().cast_mut().cast(),
                0,
                u64::from(i.cast_unsigned()),
            );
            if let Some(node_data) = bpf_kptr_xchg(
                member!(tnode.as_ptr().cast_mut(), TreeNode, node_data),
                Some(node_data),
            ) {
                bpf_obj_drop(node_data.cast());
            }
            bpf_spin_lock(lock);
            let tree = root.cast::<BpfRbRoot<TreeNode, 0>>();
            bpf_rbtree_add(tree, tnode, less);
            bpf_spin_unlock(lock);
            i += 1;
        }
        bpf_spin_lock(lock);
        'fail: {
            let mut rb_n = bpf_rbtree_root(root);
            while !rb_n.is_null() && !may_goto(&mut count) {
                let tnode = rb_n;
                let node_data =
                    raw::bpf_kptr_xchg(tnode.wrapping_add(40), ptr::null_mut());
                if node_data.is_null() {
                    ret = 86;
                    break 'fail;
                }
                let data = low32(load32(node_data, 0)).cast_signed();
                let node_data =
                    raw::bpf_kptr_xchg(tnode.wrapping_add(40), node_data);
                if !node_data.is_null() {
                    bpf_spin_unlock(lock);
                    bpf_obj_drop(Referenced::from_raw(node_data.cast()));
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
                let rb_n = raw::bpf_rbtree_first(root);
                if rb_n.is_null() {
                    bpf_spin_unlock(lock);
                    return 0;
                }
                let rb_n = raw::bpf_rbtree_remove(root, rb_n)
                    .map_or(ptr::null_mut(), Referenced::into_raw)
                    .cast::<u8>();
                if rb_n.is_null() {
                    ret = 123;
                    break 'fail;
                }
                bpf_spin_unlock(lock);
                let tnode = rb_n;
                let node_data =
                    raw::bpf_kptr_xchg(tnode.wrapping_add(40), ptr::null_mut());
                if !node_data.is_null() {
                    bpf_obj_drop(Referenced::from_raw(node_data.cast()));
                }
                bpf_obj_drop(Referenced::from_raw(tnode.cast()));
            }
            return 0;
        }
        bpf_spin_unlock(lock);
        ret
    }

    #[inline(never)]
    fn rbtree_search_kptr_ref(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        root_r: &mut [u8; 16],
        lock_r: &mut [u8; 4],
        tree_node_ref_id: u64,
        node_data_id: u64,
        mut count: u64,
    ) -> u64 {
        sleepable();
        let root_r = root_r.as_mut_ptr();
        let lock_r = lock_r.as_mut_ptr();
        let lookup_key: i32 = 16 / 2;
        let lookup_data: i32 = 16 / 2;
        let ret: u64;
        let mut i: i32 = 0;
        while i < 16 && !may_goto(&mut count) {
            let tnode_r = bpf_obj_new(tree_node_ref_id)
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>();
            if tnode_r.is_null() {
                return 167;
            }
            let node_data = bpf_obj_new(node_data_id)
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>();
            if node_data.is_null() {
                bpf_obj_drop(Referenced::from_raw(tnode_r.cast()));
                return 172;
            }
            store64(tnode_r, 40, i64::from(i).cast_unsigned());
            store32(node_data, 0, u64::from(i.cast_unsigned()));
            let node_data =
                raw::bpf_kptr_xchg(tnode_r.wrapping_add(48), node_data);
            if !node_data.is_null() {
                bpf_obj_drop(Referenced::from_raw(node_data.cast()));
            }
            let tnode_m = bpf_refcount_acquire(tnode_r)
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>();
            if tnode_m.is_null() {
                return 185;
            }
            bpf_spin_lock(lock_r);
            raw::bpf_rbtree_add(root_r, tnode_r.wrapping_add(8), less_r);
            bpf_spin_unlock(lock_r);
            bpf_obj_drop(Referenced::from_raw(tnode_m.cast()));
            i += 1;
        }
        bpf_spin_lock(lock_r);
        'fail: {
            let mut rb_n = bpf_rbtree_root(root_r);
            while !rb_n.is_null() && !may_goto(&mut count) {
                let tnode_r = rb_n.wrapping_sub(8);
                let node_data = raw::bpf_kptr_xchg(
                    tnode_r.wrapping_add(48),
                    ptr::null_mut(),
                );
                if node_data.is_null() {
                    ret = 200;
                    break 'fail;
                }
                let data = low32(load32(node_data, 0)).cast_signed();
                let node_data =
                    raw::bpf_kptr_xchg(tnode_r.wrapping_add(48), node_data);
                if !node_data.is_null() {
                    bpf_spin_unlock(lock_r);
                    bpf_obj_drop(Referenced::from_raw(node_data.cast()));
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
                let rb_n = raw::bpf_rbtree_first(root_r);
                if rb_n.is_null() {
                    bpf_spin_unlock(lock_r);
                    return 0;
                }
                let rb_n = raw::bpf_rbtree_remove(root_r, rb_n)
                    .map_or(ptr::null_mut(), Referenced::into_raw)
                    .cast::<u8>();
                if rb_n.is_null() {
                    ret = 237;
                    break 'fail;
                }
                bpf_spin_unlock(lock_r);
                let tnode_r = rb_n.wrapping_sub(8);
                let node_data = raw::bpf_kptr_xchg(
                    tnode_r.wrapping_add(48),
                    ptr::null_mut(),
                );
                if !node_data.is_null() {
                    bpf_obj_drop(Referenced::from_raw(node_data.cast()));
                }
                bpf_obj_drop(Referenced::from_raw(tnode_r.cast()));
            }
            return 0;
        }
        bpf_spin_unlock(lock_r);
        ret
    }

    #[inline(never)]
    fn non_own_ref_kptr_xchg_no_lock(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        root: &mut [u8; 16],
        lock: &mut [u8; 4],
    ) -> u64 {
        sleepable();
        bpf_spin_lock(lock.as_mut_ptr());
        let rb_n = raw::bpf_rbtree_first(root.as_mut_ptr());
        if rb_n.is_null() {
            bpf_spin_unlock(lock.as_mut_ptr());
            return 270;
        }
        bpf_spin_unlock(lock.as_mut_ptr());
        let tnode = rb_n;
        let node_data =
            raw::bpf_kptr_xchg(tnode.wrapping_add(40), ptr::null_mut());
        if node_data.is_null() {
            return 277;
        }
        let data = low32(load32(node_data, 0)).cast_signed();
        if data < 0 {
            return 281;
        }
        let node_data = raw::bpf_kptr_xchg(tnode.wrapping_add(40), node_data);
        if !node_data.is_null() {
            return 285;
        }
        0
    }

    pending!(rbtree_search_kptr, rbtree_search_kptr_ref => [LinuxSafe, XDP]);
    breaks!(non_own_ref_kptr_xchg_no_lock => [LinuxSafe, XDP]);
};

/// `progs/linked_list_fail.c:10` to `:180`, the `CHECK` and `CHECK_OP`
/// programs: `INIT` looks up `map_of_maps`, `array_map` twice (`v`, `v2`)
/// and the inner map twice (`iv`, `iv2`) for the key 0, returning 0 at the
/// first null answer, and allocates `f` (`f1`) and `f2` of `struct foo` and
/// `b` of `struct bar`, dropping the objects it holds at the first null
/// answer; then a `*_missing_lock_*` program calls `bpf_list_<op>` on a head
/// with no lock held (`&f->head`, `&ghead`, `&v->head`, `&iv->head`, pushing
/// `&b->node` or `&f->node2`), and a `*_incorrect_lock_*` program takes the
/// lock of one allocation (`&f1->lock`, `&glock`, `&glock2`, `&v->lock`,
/// `&iv->lock`) and calls `bpf_list_<op>` on the head of another (`&f2->head`,
/// `&f1->head`, `&ghead`, `&v->head`, `&v2->head`, `&iv->head`,
/// `&iv2->head`), each returning 0. `SEC("?tc")` with the table
/// `linked_list_fail_tests` of `prog_tests/linked_list.c`, which loads each
/// program alone and states `ASSERT_ERR(ret, "linked_list_fail__load must
/// fail")` with "bpf_spin_lock at off=40 must be held for bpf_list_head"
/// (`kptr`), "... off=16 ..." (`global`) and "... off=0 ..." (`map`,
/// `inner_map`) for the missing lock, and "held lock and object are not in
/// the same allocation\nbpf_spin_lock at off=40 must be held for
/// bpf_list_head" (`*_kptr_incorrect_lock_*`), "... off=16 ..."
/// (`*_global_incorrect_lock_*`) and "... off=0 ..."
/// (`*_map_incorrect_lock_*`, `*_inner_map_incorrect_lock_*`) for the lock
/// of another allocation: the kernel ends the 80 loads.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro check(
        [
            $map:ident
            $v:ident
            $v2:ident
            $iv:ident
            $iv2:ident
            $f:ident
            $f1:ident
            $f2:ident
            $b:ident
        ]
        $(
            $name:ident($($param:ident: $ty:ty),*)
                => $([$lock:expr])? $op:ident($($arg:expr),+);
        )+
    ) {
        $(
            #[inline(never)]
            #[allow(unused_variables)]
            fn $name(
                _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
                $map: Option<&u8>,
                $v: Option<&mut [u8; 24]>,
                $v2: Option<&mut [u8; 24]>,
                $iv: Option<&mut [u8; 24]>,
                $iv2: Option<&mut [u8; 24]>,
                foo_id: u64,
                bar_id: u64,
                $($param: $ty),*
            ) -> u64 {
                let Some($map) = $map else {
                    return 0;
                };
                let Some($v) = $v else {
                    return 0;
                };
                let Some($v2) = $v2 else {
                    return 0;
                };
                let Some($iv) = $iv else {
                    return 0;
                };
                let Some($iv2) = $iv2 else {
                    return 0;
                };
                let $f = bpf_obj_new(foo_id)
.map_or(ptr::null_mut(), Referenced::into_raw)
.cast::<u8>();
                if $f.is_null() {
                    return 0;
                }
                let $f1 = $f;
                let $f2 = bpf_obj_new(foo_id)
.map_or(ptr::null_mut(), Referenced::into_raw)
.cast::<u8>();
                if $f2.is_null() {
                    bpf_obj_drop(Referenced::from_raw($f1.cast()));
                    return 0;
                }
                let $b = bpf_obj_new(bar_id)
.map_or(ptr::null_mut(), Referenced::into_raw)
.cast::<u8>();
                if $b.is_null() {
                    bpf_obj_drop(Referenced::from_raw($f2.cast()));
                    bpf_obj_drop(Referenced::from_raw($f1.cast()));
                    return 0;
                }
                $(bpf_spin_lock($lock);)?
                raw::$op($($arg),+);
                0
            }
        )+
    }

    check!(
        [map v v2 iv iv2 f f1 f2 b]
        kptr_missing_lock_pop_front() => bpf_list_pop_front(f.wrapping_add(24));
        kptr_missing_lock_pop_back() => bpf_list_pop_back(f.wrapping_add(24));
        global_missing_lock_pop_front(ghead: &mut [u8; 16])
            => bpf_list_pop_front(ghead.as_mut_ptr());
        global_missing_lock_pop_back(ghead: &mut [u8; 16])
            => bpf_list_pop_back(ghead.as_mut_ptr());
        map_missing_lock_pop_front()
            => bpf_list_pop_front(v.as_mut_ptr().wrapping_add(8));
        map_missing_lock_pop_back()
            => bpf_list_pop_back(v.as_mut_ptr().wrapping_add(8));
        inner_map_missing_lock_pop_front()
            => bpf_list_pop_front(iv.as_mut_ptr().wrapping_add(8));
        inner_map_missing_lock_pop_back()
            => bpf_list_pop_back(iv.as_mut_ptr().wrapping_add(8));
        kptr_missing_lock_push_front()
            => bpf_list_push_front(f.wrapping_add(24), b);
        kptr_missing_lock_push_back()
            => bpf_list_push_back(f.wrapping_add(24), b);
        global_missing_lock_push_front(ghead: &mut [u8; 16])
            => bpf_list_push_front(ghead.as_mut_ptr(), f.wrapping_add(48));
        global_missing_lock_push_back(ghead: &mut [u8; 16])
            => bpf_list_push_back(ghead.as_mut_ptr(), f.wrapping_add(48));
        map_missing_lock_push_front() => bpf_list_push_front(
            v.as_mut_ptr().wrapping_add(8),
            f.wrapping_add(48)
        );
        map_missing_lock_push_back() => bpf_list_push_back(
            v.as_mut_ptr().wrapping_add(8),
            f.wrapping_add(48)
        );
        inner_map_missing_lock_push_front() => bpf_list_push_front(
            iv.as_mut_ptr().wrapping_add(8),
            f.wrapping_add(48)
        );
        inner_map_missing_lock_push_back() => bpf_list_push_back(
            iv.as_mut_ptr().wrapping_add(8),
            f.wrapping_add(48)
        );
    );

    check!(
        [map v v2 iv iv2 f f1 f2 b]
        kptr_kptr_incorrect_lock_pop_front()
            => [f1.wrapping_add(40)] bpf_list_pop_front(f2.wrapping_add(24));
        kptr_global_incorrect_lock_pop_front(ghead: &mut [u8; 16])
            => [f1.wrapping_add(40)] bpf_list_pop_front(ghead.as_mut_ptr());
        kptr_map_incorrect_lock_pop_front()
            => [f1.wrapping_add(40)] bpf_list_pop_front(v.as_mut_ptr().wrapping_add(8));
        kptr_inner_map_incorrect_lock_pop_front()
            => [f1.wrapping_add(40)] bpf_list_pop_front(iv.as_mut_ptr().wrapping_add(8));
        global_global_incorrect_lock_pop_front(glock2: &mut [u8; 4], ghead: &mut [u8; 16])
            => [glock2.as_mut_ptr()] bpf_list_pop_front(ghead.as_mut_ptr());
        global_kptr_incorrect_lock_pop_front(glock: &mut [u8; 4])
            => [glock.as_mut_ptr()] bpf_list_pop_front(f1.wrapping_add(24));
        global_map_incorrect_lock_pop_front(glock: &mut [u8; 4])
            => [glock.as_mut_ptr()] bpf_list_pop_front(v.as_mut_ptr().wrapping_add(8));
        global_inner_map_incorrect_lock_pop_front(glock: &mut [u8; 4])
            => [glock.as_mut_ptr()] bpf_list_pop_front(iv.as_mut_ptr().wrapping_add(8));
        map_map_incorrect_lock_pop_front()
            => [v.as_mut_ptr()] bpf_list_pop_front(v2.as_mut_ptr().wrapping_add(8));
        map_kptr_incorrect_lock_pop_front()
            => [v.as_mut_ptr()] bpf_list_pop_front(f2.wrapping_add(24));
        map_global_incorrect_lock_pop_front(ghead: &mut [u8; 16])
            => [v.as_mut_ptr()] bpf_list_pop_front(ghead.as_mut_ptr());
        map_inner_map_incorrect_lock_pop_front()
            => [v.as_mut_ptr()] bpf_list_pop_front(iv.as_mut_ptr().wrapping_add(8));
        inner_map_inner_map_incorrect_lock_pop_front()
            => [iv.as_mut_ptr()] bpf_list_pop_front(iv2.as_mut_ptr().wrapping_add(8));
        inner_map_kptr_incorrect_lock_pop_front()
            => [iv.as_mut_ptr()] bpf_list_pop_front(f2.wrapping_add(24));
        inner_map_global_incorrect_lock_pop_front(ghead: &mut [u8; 16])
            => [iv.as_mut_ptr()] bpf_list_pop_front(ghead.as_mut_ptr());
        inner_map_map_incorrect_lock_pop_front()
            => [iv.as_mut_ptr()] bpf_list_pop_front(v.as_mut_ptr().wrapping_add(8));
        kptr_kptr_incorrect_lock_pop_back()
            => [f1.wrapping_add(40)] bpf_list_pop_back(f2.wrapping_add(24));
        kptr_global_incorrect_lock_pop_back(ghead: &mut [u8; 16])
            => [f1.wrapping_add(40)] bpf_list_pop_back(ghead.as_mut_ptr());
        kptr_map_incorrect_lock_pop_back()
            => [f1.wrapping_add(40)] bpf_list_pop_back(v.as_mut_ptr().wrapping_add(8));
        kptr_inner_map_incorrect_lock_pop_back()
            => [f1.wrapping_add(40)] bpf_list_pop_back(iv.as_mut_ptr().wrapping_add(8));
        global_global_incorrect_lock_pop_back(glock2: &mut [u8; 4], ghead: &mut [u8; 16])
            => [glock2.as_mut_ptr()] bpf_list_pop_back(ghead.as_mut_ptr());
        global_kptr_incorrect_lock_pop_back(glock: &mut [u8; 4])
            => [glock.as_mut_ptr()] bpf_list_pop_back(f1.wrapping_add(24));
        global_map_incorrect_lock_pop_back(glock: &mut [u8; 4])
            => [glock.as_mut_ptr()] bpf_list_pop_back(v.as_mut_ptr().wrapping_add(8));
        global_inner_map_incorrect_lock_pop_back(glock: &mut [u8; 4])
            => [glock.as_mut_ptr()] bpf_list_pop_back(iv.as_mut_ptr().wrapping_add(8));
        map_map_incorrect_lock_pop_back()
            => [v.as_mut_ptr()] bpf_list_pop_back(v2.as_mut_ptr().wrapping_add(8));
        map_kptr_incorrect_lock_pop_back()
            => [v.as_mut_ptr()] bpf_list_pop_back(f2.wrapping_add(24));
        map_global_incorrect_lock_pop_back(ghead: &mut [u8; 16])
            => [v.as_mut_ptr()] bpf_list_pop_back(ghead.as_mut_ptr());
        map_inner_map_incorrect_lock_pop_back()
            => [v.as_mut_ptr()] bpf_list_pop_back(iv.as_mut_ptr().wrapping_add(8));
        inner_map_inner_map_incorrect_lock_pop_back()
            => [iv.as_mut_ptr()] bpf_list_pop_back(iv2.as_mut_ptr().wrapping_add(8));
        inner_map_kptr_incorrect_lock_pop_back()
            => [iv.as_mut_ptr()] bpf_list_pop_back(f2.wrapping_add(24));
        inner_map_global_incorrect_lock_pop_back(ghead: &mut [u8; 16])
            => [iv.as_mut_ptr()] bpf_list_pop_back(ghead.as_mut_ptr());
        inner_map_map_incorrect_lock_pop_back()
            => [iv.as_mut_ptr()] bpf_list_pop_back(v.as_mut_ptr().wrapping_add(8));
        kptr_kptr_incorrect_lock_push_front()
            => [f1.wrapping_add(40)] bpf_list_push_front(f2.wrapping_add(24), b);
        kptr_global_incorrect_lock_push_front(ghead: &mut [u8; 16])
            => [f1.wrapping_add(40)] bpf_list_push_front(ghead.as_mut_ptr(), f.wrapping_add(48));
        kptr_map_incorrect_lock_push_front()
            => [f1.wrapping_add(40)] bpf_list_push_front(v.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        kptr_inner_map_incorrect_lock_push_front()
            => [f1.wrapping_add(40)] bpf_list_push_front(iv.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        global_global_incorrect_lock_push_front(glock2: &mut [u8; 4], ghead: &mut [u8; 16])
            => [glock2.as_mut_ptr()] bpf_list_push_front(ghead.as_mut_ptr(), f.wrapping_add(48));
        global_kptr_incorrect_lock_push_front(glock: &mut [u8; 4])
            => [glock.as_mut_ptr()] bpf_list_push_front(f1.wrapping_add(24), b);
        global_map_incorrect_lock_push_front(glock: &mut [u8; 4])
            => [glock.as_mut_ptr()] bpf_list_push_front(v.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        global_inner_map_incorrect_lock_push_front(glock: &mut [u8; 4])
            => [glock.as_mut_ptr()] bpf_list_push_front(iv.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        map_map_incorrect_lock_push_front()
            => [v.as_mut_ptr()] bpf_list_push_front(v2.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        map_kptr_incorrect_lock_push_front()
            => [v.as_mut_ptr()] bpf_list_push_front(f2.wrapping_add(24), b);
        map_global_incorrect_lock_push_front(ghead: &mut [u8; 16])
            => [v.as_mut_ptr()] bpf_list_push_front(ghead.as_mut_ptr(), f.wrapping_add(48));
        map_inner_map_incorrect_lock_push_front()
            => [v.as_mut_ptr()] bpf_list_push_front(iv.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        inner_map_inner_map_incorrect_lock_push_front()
            => [iv.as_mut_ptr()] bpf_list_push_front(iv2.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        inner_map_kptr_incorrect_lock_push_front()
            => [iv.as_mut_ptr()] bpf_list_push_front(f2.wrapping_add(24), b);
        inner_map_global_incorrect_lock_push_front(ghead: &mut [u8; 16])
            => [iv.as_mut_ptr()] bpf_list_push_front(ghead.as_mut_ptr(), f.wrapping_add(48));
        inner_map_map_incorrect_lock_push_front()
            => [iv.as_mut_ptr()] bpf_list_push_front(v.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        kptr_kptr_incorrect_lock_push_back()
            => [f1.wrapping_add(40)] bpf_list_push_back(f2.wrapping_add(24), b);
        kptr_global_incorrect_lock_push_back(ghead: &mut [u8; 16])
            => [f1.wrapping_add(40)] bpf_list_push_back(ghead.as_mut_ptr(), f.wrapping_add(48));
        kptr_map_incorrect_lock_push_back()
            => [f1.wrapping_add(40)] bpf_list_push_back(v.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        kptr_inner_map_incorrect_lock_push_back()
            => [f1.wrapping_add(40)] bpf_list_push_back(iv.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        global_global_incorrect_lock_push_back(glock2: &mut [u8; 4], ghead: &mut [u8; 16])
            => [glock2.as_mut_ptr()] bpf_list_push_back(ghead.as_mut_ptr(), f.wrapping_add(48));
        global_kptr_incorrect_lock_push_back(glock: &mut [u8; 4])
            => [glock.as_mut_ptr()] bpf_list_push_back(f1.wrapping_add(24), b);
        global_map_incorrect_lock_push_back(glock: &mut [u8; 4])
            => [glock.as_mut_ptr()] bpf_list_push_back(v.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        global_inner_map_incorrect_lock_push_back(glock: &mut [u8; 4])
            => [glock.as_mut_ptr()] bpf_list_push_back(iv.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        map_map_incorrect_lock_push_back()
            => [v.as_mut_ptr()] bpf_list_push_back(v2.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        map_kptr_incorrect_lock_push_back()
            => [v.as_mut_ptr()] bpf_list_push_back(f2.wrapping_add(24), b);
        map_global_incorrect_lock_push_back(ghead: &mut [u8; 16])
            => [v.as_mut_ptr()] bpf_list_push_back(ghead.as_mut_ptr(), f.wrapping_add(48));
        map_inner_map_incorrect_lock_push_back()
            => [v.as_mut_ptr()] bpf_list_push_back(iv.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        inner_map_inner_map_incorrect_lock_push_back()
            => [iv.as_mut_ptr()] bpf_list_push_back(iv2.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
        inner_map_kptr_incorrect_lock_push_back()
            => [iv.as_mut_ptr()] bpf_list_push_back(f2.wrapping_add(24), b);
        inner_map_global_incorrect_lock_push_back(ghead: &mut [u8; 16])
            => [iv.as_mut_ptr()] bpf_list_push_back(ghead.as_mut_ptr(), f.wrapping_add(48));
        inner_map_map_incorrect_lock_push_back()
            => [iv.as_mut_ptr()] bpf_list_push_back(v.as_mut_ptr().wrapping_add(8), f.wrapping_add(48));
    );

    breaks!(
        kptr_missing_lock_pop_front,
        kptr_missing_lock_pop_back,
        global_missing_lock_pop_front,
        global_missing_lock_pop_back,
        map_missing_lock_pop_front,
        map_missing_lock_pop_back,
        inner_map_missing_lock_pop_front,
        inner_map_missing_lock_pop_back,
        kptr_missing_lock_push_front,
        kptr_missing_lock_push_back,
        global_missing_lock_push_front,
        global_missing_lock_push_back,
        map_missing_lock_push_front,
        map_missing_lock_push_back,
        inner_map_missing_lock_push_front,
        inner_map_missing_lock_push_back,
        kptr_kptr_incorrect_lock_pop_front,
        kptr_global_incorrect_lock_pop_front,
        kptr_map_incorrect_lock_pop_front,
        kptr_inner_map_incorrect_lock_pop_front,
        global_global_incorrect_lock_pop_front,
        global_kptr_incorrect_lock_pop_front,
        global_map_incorrect_lock_pop_front,
        global_inner_map_incorrect_lock_pop_front,
        map_map_incorrect_lock_pop_front,
        map_kptr_incorrect_lock_pop_front,
        map_global_incorrect_lock_pop_front,
        map_inner_map_incorrect_lock_pop_front,
        inner_map_inner_map_incorrect_lock_pop_front,
        inner_map_kptr_incorrect_lock_pop_front,
        inner_map_global_incorrect_lock_pop_front,
        inner_map_map_incorrect_lock_pop_front,
        kptr_kptr_incorrect_lock_pop_back,
        kptr_global_incorrect_lock_pop_back,
        kptr_map_incorrect_lock_pop_back,
        kptr_inner_map_incorrect_lock_pop_back,
        global_global_incorrect_lock_pop_back,
        global_kptr_incorrect_lock_pop_back,
        global_map_incorrect_lock_pop_back,
        global_inner_map_incorrect_lock_pop_back,
        map_map_incorrect_lock_pop_back,
        map_kptr_incorrect_lock_pop_back,
        map_global_incorrect_lock_pop_back,
        map_inner_map_incorrect_lock_pop_back,
        inner_map_inner_map_incorrect_lock_pop_back,
        inner_map_kptr_incorrect_lock_pop_back,
        inner_map_global_incorrect_lock_pop_back,
        inner_map_map_incorrect_lock_pop_back,
        kptr_kptr_incorrect_lock_push_front,
        kptr_global_incorrect_lock_push_front,
        kptr_map_incorrect_lock_push_front,
        kptr_inner_map_incorrect_lock_push_front,
        global_global_incorrect_lock_push_front,
        global_kptr_incorrect_lock_push_front,
        global_map_incorrect_lock_push_front,
        global_inner_map_incorrect_lock_push_front,
        map_map_incorrect_lock_push_front,
        map_kptr_incorrect_lock_push_front,
        map_global_incorrect_lock_push_front,
        map_inner_map_incorrect_lock_push_front,
        inner_map_inner_map_incorrect_lock_push_front,
        inner_map_kptr_incorrect_lock_push_front,
        inner_map_global_incorrect_lock_push_front,
        inner_map_map_incorrect_lock_push_front,
        kptr_kptr_incorrect_lock_push_back,
        kptr_global_incorrect_lock_push_back,
        kptr_map_incorrect_lock_push_back,
        kptr_inner_map_incorrect_lock_push_back,
        global_global_incorrect_lock_push_back,
        global_kptr_incorrect_lock_push_back,
        global_map_incorrect_lock_push_back,
        global_inner_map_incorrect_lock_push_back,
        map_map_incorrect_lock_push_back,
        map_kptr_incorrect_lock_push_back,
        map_global_incorrect_lock_push_back,
        map_inner_map_incorrect_lock_push_back,
        inner_map_inner_map_incorrect_lock_push_back,
        inner_map_kptr_incorrect_lock_push_back,
        inner_map_global_incorrect_lock_push_back,
        inner_map_map_incorrect_lock_push_back,
        => [LinuxSafe, XDP]
    );
};

/// `progs/linked_list_fail.c:181` to `:236`, `map_compat_kprobe`,
/// `map_compat_kretprobe`, `map_compat_tp`, `map_compat_perf`,
/// `map_compat_raw_tp` and `map_compat_raw_tp_w`: a `kprobe`, `kretprobe`,
/// `tracepoint`, `perf_event`, `raw_tp` and `raw_tp.w` program calls
/// `bpf_list_push_front(&ghead, NULL)`, its first instruction the
/// `ld_imm64` of `.bss.A`, a map whose BTF holds a `struct bpf_list_head`.
/// `linked_list_fail_tests` of `prog_tests/linked_list.c` with "tracing progs
/// cannot use bpf_{list_head,rb_root} yet" six times, the check of the maps
/// a tracing program uses that the kernel runs at the `ld_imm64` before it
/// walks a path: the kernel ends the six loads.
const _: () = {
    #[inline(never)]
    fn map_compat_kprobe(_context: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn map_compat_kretprobe(_context: &PtRegs<BPF_PROG_TYPE_KPROBE>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn map_compat_tp(_context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn map_compat_perf(
        _context: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn map_compat_raw_tp(
        _context: &BpfRawTracepointArgs<12, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn map_compat_raw_tp_w(
        _context: &BpfRawTracepointArgs<
            12,
            BPF_PROG_TYPE_RAW_TRACEPOINT_WRITABLE,
        >,
    ) -> u64 {
        ended()
    }

    breaks!(
        map_compat_kprobe,
        map_compat_kretprobe,
        map_compat_tp,
        map_compat_perf,
        map_compat_raw_tp,
        map_compat_raw_tp_w,
        => [LinuxSafe, XDP]
    );
};

/// `progs/linked_list_fail.c:222` to `:440`, the allocations of `tc`
/// programs: `bpf_obj_new_impl(~0UL, NULL)`; `bpf_obj_new_impl` of the type
/// id of `int` with the `meta` `(void *)42`; `bpf_obj_new` of a union; the
/// `hi` (8) of `cells[0]` of `struct obj_new_flex` (`hdr` 0 and the
/// flexible `cells` of 8-byte elements from 4, 4 bytes in all) stored past
/// the null check; `bpf_obj_drop(f + 1)` of a `struct foo`; `data` (44)
/// loaded from the answer of `bpf_obj_new` before its null check; an object
/// left undropped; `data` loaded past `bpf_obj_drop(f)`; the pointer field
/// `ptr` (0) of a new `struct test1` handed to `bpf_this_cpu_ptr`; the
/// `int` at `lock` (40), `head` (24) and `node2` (48) of a new `struct foo`
/// loaded or stored; `data` (44) of a `struct foo` written under `glock`,
/// pushed into `ghead` by `node2` and loaded past the unlock; and the
/// `node2` of one `struct foo` pushed twice in one region. The table
/// `linked_list_fail_tests` of `prog_tests/linked_list.c` states
/// `ASSERT_ERR` with "local type ID argument must be in range [0,
/// U32_MAX]", "bpf_obj_new/bpf_percpu_obj_new type ID argument must be of a
/// struct" (twice), "access beyond struct obj_new_flex", "R1 must have zero
/// offset when passed to release func", "R0 invalid mem access
/// 'ptr_or_null_'", "Unreleased reference id=", "invalid mem access
/// 'scalar'", "type=rdonly_untrusted_mem expected=percpu_ptr_", "direct
/// access to bpf_spin_lock is disallowed" (twice), "direct access to
/// bpf_list_head is disallowed" (twice), "direct access to bpf_list_node is
/// disallowed" (twice), "invalid mem access 'scalar'" (twice) and "R2
/// expected pointer to allocated object" (twice): the kernel ends the 19
/// loads.
const _: () = {
    #[inline(never)]
    fn obj_type_id_oor(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn obj_new_no_composite(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn obj_new_no_struct(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        ended()
    }

    #[inline(never)]
    fn obj_new_flex_array(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let Some(p) = bpf_obj_new_impl(local_type_id, ptr::null_mut()) else {
            return 0;
        };
        ended();
        bpf_obj_drop_impl(p, ptr::null_mut());
        0
    }

    #[inline(never)]
    fn obj_drop_non_zero_off(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let f = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if f.is_null() {
            return 0;
        }
        bpf_obj_drop(Referenced::from_raw(f.wrapping_add(1).cast()));
        0
    }

    #[inline(never)]
    fn new_null_ret(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        load32(
            bpf_obj_new(local_type_id)
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>(),
            44,
        )
    }

    #[inline(never)]
    fn obj_new_acq(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let _acquired = bpf_obj_new(local_type_id);
        0
    }

    #[inline(never)]
    fn use_after_drop(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let f = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if f.is_null() {
            return 0;
        }
        bpf_obj_drop(Referenced::from_raw(f.cast()));
        load32(f, 44)
    }

    #[inline(never)]
    fn ptr_walk_scalar(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let Some(p) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        bpf_this_cpu_ptr(ptr::with_exposed_provenance(offset(load64(
            p.as_ptr(),
            0,
        ))));
        0
    }

    #[inline(never)]
    fn direct_read_lock(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let Some(_f) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn direct_write_lock(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let Some(_f) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn direct_read_head(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let Some(_f) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn direct_write_head(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let Some(_f) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn direct_read_node(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let Some(_f) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn direct_write_node(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let Some(_f) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        ended()
    }

    #[inline(always)]
    fn use_after_unlock(
        local_type_id: u64,
        glock: &mut [u8; 4],
        ghead: &mut [u8; 16],
        push_front: bool,
    ) -> u64 {
        let f = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if f.is_null() {
            return 0;
        }
        bpf_spin_lock(glock.as_mut_ptr());
        store32(f, 44, 42);
        if push_front {
            raw::bpf_list_push_front(ghead.as_mut_ptr(), f.wrapping_add(48));
        } else {
            raw::bpf_list_push_back(ghead.as_mut_ptr(), f.wrapping_add(48));
        }
        bpf_spin_unlock(glock.as_mut_ptr());
        load32(f, 44)
    }

    #[inline(never)]
    fn use_after_unlock_push_front(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        ghead: &mut [u8; 16],
    ) -> u64 {
        use_after_unlock(local_type_id, glock, ghead, true)
    }

    #[inline(never)]
    fn use_after_unlock_push_back(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        ghead: &mut [u8; 16],
    ) -> u64 {
        use_after_unlock(local_type_id, glock, ghead, false)
    }

    #[inline(always)]
    fn list_double_add(
        local_type_id: u64,
        glock: &mut [u8; 4],
        ghead: &mut [u8; 16],
        push_front: bool,
    ) -> u64 {
        let f = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if f.is_null() {
            return 0;
        }
        bpf_spin_lock(glock.as_mut_ptr());
        if push_front {
            raw::bpf_list_push_front(ghead.as_mut_ptr(), f.wrapping_add(48));
            raw::bpf_list_push_front(ghead.as_mut_ptr(), f.wrapping_add(48));
        } else {
            raw::bpf_list_push_back(ghead.as_mut_ptr(), f.wrapping_add(48));
            raw::bpf_list_push_back(ghead.as_mut_ptr(), f.wrapping_add(48));
        }
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn double_push_front(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        ghead: &mut [u8; 16],
    ) -> u64 {
        list_double_add(local_type_id, glock, ghead, true)
    }

    #[inline(never)]
    fn double_push_back(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        ghead: &mut [u8; 16],
    ) -> u64 {
        list_double_add(local_type_id, glock, ghead, false)
    }

    breaks!(
        obj_type_id_oor,
        obj_new_no_composite,
        obj_new_no_struct,
        obj_new_flex_array,
        obj_drop_non_zero_off,
        new_null_ret,
        obj_new_acq,
        use_after_drop,
        ptr_walk_scalar,
        direct_read_lock,
        direct_write_lock,
        direct_read_head,
        direct_write_head,
        direct_read_node,
        direct_write_node,
        use_after_unlock_push_front,
        use_after_unlock_push_back,
        double_push_front,
        double_push_back,
        => [LinuxSafe, XDP]
    );
};

/// `progs/linked_list_fail.c:442` to `:632`, the heads and nodes the BTF
/// leaves out, under `glock` unless named: a new `struct { int data; }`
/// pushed into `ghead`; the `node` (0) of a `struct bar` pushed into
/// `ghead`, which holds `struct foo` by `node2`; `&f->node2 +
/// ctx->protocol`, `&f->node2 + 1` and `&f->node` of a `struct foo` pushed
/// into `ghead`; a new `struct { int data; }` handed as the head, the
/// region closed by a second `bpf_spin_lock`; `&ghead + ctx->protocol` and
/// `&f->head + ctx->protocol` handed as the head; `&f->head + 1` under
/// `f->lock` with the `node` of a `struct bar`; `&ghead + 1`; and the node
/// `bpf_list_pop_front` or `bpf_list_pop_back` (the `op` the source passes,
/// which the compiler resolves to the direct call) answers from the `head` (0)
/// of a new `struct { struct bpf_list_head head __contains(foo, node2);
/// struct bpf_spin_lock lock; }` under its `lock` (16), handed to
/// `bpf_spin_lock` past its null check. The table `linked_list_fail_tests`
/// of `prog_tests/linked_list.c` states `ASSERT_ERR` with "bpf_list_node not
/// found at offset=0", "operation on bpf_list_head expects arg#1
/// bpf_list_node at offset=48 in struct foo, but arg is at offset=0 in
/// struct bar", "variable ptr_ access var_off=(0x0; 0x1ffffffff)
/// disallowed", "bpf_list_node not found at offset=49", "arg#1 offset=0, but
/// expected bpf_list_node at offset=48 in struct foo", "bpf_list_head not
/// found at offset=0", "R1 doesn't have constant offset", "variable ptr_
/// access var_off=(0x0; 0x1ffffffff) disallowed", "bpf_list_head not found
/// at offset=25", "bpf_list_head not found at offset=1" and "off 48 doesn't
/// point to 'struct bpf_spin_lock' that is at 40" (twice): the kernel ends
/// the 12 loads. Each of these arguments, which the kernel ends from the
/// BTF of the head or the node wherever it stands, reads as [`ended`] at its
/// call.
const _: () = {
    #[inline(never)]
    fn no_node_value_type(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
    ) -> u64 {
        let Some(_p) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        bpf_spin_lock(glock.as_mut_ptr());
        ended();
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn incorrect_value_type(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
    ) -> u64 {
        let Some(_b) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        bpf_spin_lock(glock.as_mut_ptr());
        ended();
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn incorrect_node_var_off(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        _protocol: u32,
    ) -> u64 {
        let Some(_f) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        bpf_spin_lock(glock.as_mut_ptr());
        ended();
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn incorrect_node_off1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
    ) -> u64 {
        let Some(_f) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        bpf_spin_lock(glock.as_mut_ptr());
        ended();
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn incorrect_node_off2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
    ) -> u64 {
        let Some(_f) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        bpf_spin_lock(glock.as_mut_ptr());
        ended();
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn no_head_type(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
    ) -> u64 {
        let Some(_p) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        bpf_spin_lock(glock.as_mut_ptr());
        ended();
        bpf_spin_lock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn incorrect_head_var_off1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        _protocol: u32,
    ) -> u64 {
        let Some(_f) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        bpf_spin_lock(glock.as_mut_ptr());
        ended();
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn incorrect_head_var_off2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        _protocol: u32,
    ) -> u64 {
        let Some(_f) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        bpf_spin_lock(glock.as_mut_ptr());
        ended();
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn incorrect_head_off1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        foo_id: u64,
        bar_id: u64,
    ) -> u64 {
        let f = bpf_obj_new(foo_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if f.is_null() {
            return 0;
        }
        let b = bpf_obj_new(bar_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if b.is_null() {
            bpf_obj_drop(Referenced::from_raw(f.cast()));
            return 0;
        }
        bpf_spin_lock(f.wrapping_add(40));
        ended();
        bpf_spin_unlock(f.wrapping_add(40));
        0
    }

    #[inline(never)]
    fn incorrect_head_off2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
    ) -> u64 {
        let Some(_f) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        bpf_spin_lock(glock.as_mut_ptr());
        ended();
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(always)]
    fn pop_ptr_off(local_type_id: u64, front: bool) -> u64 {
        let p = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if p.is_null() {
            return 0;
        }
        bpf_spin_lock(p.wrapping_add(16));
        let n = if front {
            raw::bpf_list_pop_front(p)
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>()
        } else {
            raw::bpf_list_pop_back(p)
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>()
        };
        bpf_spin_unlock(p.wrapping_add(16));
        if n.is_null() {
            return 0;
        }
        ended()
    }

    #[inline(never)]
    fn pop_front_off(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        pop_ptr_off(local_type_id, true)
    }

    #[inline(never)]
    fn pop_back_off(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        pop_ptr_off(local_type_id, false)
    }

    breaks!(
        no_node_value_type,
        incorrect_value_type,
        incorrect_node_var_off,
        incorrect_node_off1,
        incorrect_node_off2,
        no_head_type,
        incorrect_head_var_off1,
        incorrect_head_var_off2,
        incorrect_head_off1,
        incorrect_head_off2,
        pop_front_off,
        pop_back_off,
        => [LinuxSafe, XDP]
    );
};

/// `progs/linked_list.c:27` to `:489`, the programs
/// `linked_list__open_and_load` loads together: `list_push_pop` allocates a
/// `struct foo`, pops the front and the back of the empty list under its
/// lock, pushes the object with `data` 42 to the front, pops it from the
/// back, checks `data`, pushes it back with `data` 13, pops it from the
/// front, checks and drops it, and pops both ends of the empty list once
/// more, each step returning its own number (2 to 10) where it finds the
/// list other than it left it; `list_push_pop_multiple` pushes 200 objects
/// to the front two at a time (`data` `i` and `i + 1`), moves each from the
/// front to the back checking `data` against `200 - i - 1`, then pops each
/// from the back checking `data` against `i`; `list_in_list` pushes 8
/// `struct bar` (`data` `i`) into the `head` of a `struct foo` under its own
/// `lock` (40), pushes the `struct foo` into the list, pops it and its 8
/// nodes back in order; each runs with `leave_in_map` false and then true,
/// the second run returning 0 right past the push; `clear_list` pops and
/// drops up to `MAX_LIST_CLEAR_NODES` (256) nodes, returning 0 at the empty
/// list and 1 past the bound. The lists stand in the value of `array_map`
/// (`lock` 0, `head` 8), in the value of the inner map of `map_of_maps`, in
/// `ghead` under `glock`, in `ghead_nested.inner` (`struct head_nested`, 32
/// bytes in `.bss.D`: `dummy` 0, `inner.lock` 8, `inner.head` 16) and in
/// `ghead_array[0]`, `ghead_array[1]` and `ghead_array_one[0]` under
/// `glock_c` (`.bss.C`). `prog_tests/linked_list.c` states
/// `ASSERT_OK_PTR(linked_list__open_and_load())` with the return value 0 of
/// each `tc` program: the kernel loads the 16 programs.
const _: () = {
    /// `struct bar` (`progs/linked_list.h`, 32 bytes): `node` 0, `data` 24.
    #[repr(C)]
    struct Bar {
        node: BpfListNode,
        data: i32,
    }

    /// `struct foo` (`progs/linked_list.h`, 72 bytes): `node` 0, `head` 24
    /// (`__contains(bar, node)`), `lock` 40, `data` 44, `node2` 48.
    #[repr(C)]
    struct Foo {
        node: BpfListNode,
        head: BpfListHead<Bar, { core::mem::offset_of!(Bar, node) }>,
        lock: BpfSpinLock,
        data: i32,
        node2: BpfListNode,
    }

    /// The head of a list of `struct foo` linked through `node2`
    /// (`__contains(foo, node2)`).
    type FooHead = BpfListHead<Foo, { core::mem::offset_of!(Foo, node2) }>;

    /// `struct map_value` (`progs/linked_list.h`, 24 bytes): `lock` 0,
    /// `data` 4, `head` 8, the value of `array_map` and of the inner map of
    /// `map_of_maps`.
    #[repr(C)]
    struct MapValue {
        lock: BpfSpinLock,
        data: i32,
        head: FooHead,
    }

    /// `struct head_nested_inner` (`progs/linked_list.c`, 24 bytes): `lock`
    /// 0, `head` 8.
    #[repr(C)]
    struct HeadNestedInner {
        lock: BpfSpinLock,
        head: FooHead,
    }

    /// `struct head_nested` (`progs/linked_list.c`, 32 bytes): `dummy` 0,
    /// `inner` 8.
    #[repr(C)]
    struct HeadNested {
        dummy: i32,
        inner: HeadNestedInner,
    }

    #[inline(always)]
    fn list_push_pop(
        foo_id: u64,
        lock: *mut u8,
        head: *mut FooHead,
        leave_in_map: bool,
    ) -> u64 {
        let Some(f) = bpf_obj_new(foo_id) else {
            return 2;
        };
        let f = f.cast::<Foo>();
        bpf_spin_lock(lock);
        let n = bpf_list_pop_front(head);
        bpf_spin_unlock(lock);
        if let Some(n) = n {
            bpf_obj_drop(n.cast());
            bpf_obj_drop(f.cast());
            return 3;
        }
        bpf_spin_lock(lock);
        let n = bpf_list_pop_back(head);
        bpf_spin_unlock(lock);
        if let Some(n) = n {
            bpf_obj_drop(n.cast());
            bpf_obj_drop(f.cast());
            return 4;
        }
        bpf_spin_lock(lock);
        store32(f.as_ptr().cast_mut().cast(), 44, 42);
        bpf_list_push_front(head, f);
        bpf_spin_unlock(lock);
        if leave_in_map {
            return 0;
        }
        bpf_spin_lock(lock);
        let n = bpf_list_pop_back(head);
        bpf_spin_unlock(lock);
        let Some(f) = n else {
            return 5;
        };
        if f.data != 42 {
            bpf_obj_drop(f.cast());
            return 6;
        }
        bpf_spin_lock(lock);
        store32(f.as_ptr().cast_mut().cast(), 44, 13);
        bpf_list_push_front(head, f);
        bpf_spin_unlock(lock);
        bpf_spin_lock(lock);
        let n = bpf_list_pop_front(head);
        bpf_spin_unlock(lock);
        let Some(f) = n else {
            return 7;
        };
        if f.data != 13 {
            bpf_obj_drop(f.cast());
            return 8;
        }
        bpf_obj_drop(f.cast());
        bpf_spin_lock(lock);
        let n = bpf_list_pop_front(head);
        bpf_spin_unlock(lock);
        if let Some(n) = n {
            bpf_obj_drop(n.cast());
            return 9;
        }
        bpf_spin_lock(lock);
        let n = bpf_list_pop_back(head);
        bpf_spin_unlock(lock);
        if let Some(n) = n {
            bpf_obj_drop(n.cast());
            return 10;
        }
        0
    }

    #[inline(always)]
    fn list_push_pop_multiple(
        foo_id: u64,
        lock: *mut u8,
        head: *mut FooHead,
        leave_in_map: bool,
    ) -> u64 {
        if 200 % 2 != 0 {
            return 10;
        }
        let mut i: i32 = 0;
        while i < 200 {
            let Some(fi) = bpf_obj_new(foo_id) else {
                return 2;
            };
            let fi = fi.cast::<Foo>();
            store32(
                fi.as_ptr().cast_mut().cast(),
                44,
                u64::from(i.cast_unsigned()),
            );
            let Some(fi1) = bpf_obj_new(foo_id) else {
                bpf_obj_drop(fi.cast());
                return 9;
            };
            let fi1 = fi1.cast::<Foo>();
            store32(
                fi1.as_ptr().cast_mut().cast(),
                44,
                u64::from((i + 1).cast_unsigned()),
            );
            bpf_spin_lock(lock);
            bpf_list_push_front(head, fi);
            bpf_list_push_front(head, fi1);
            bpf_spin_unlock(lock);
            i += 2;
        }
        let mut i: u64 = 0;
        while i < 200 {
            bpf_spin_lock(lock);
            let n = bpf_list_pop_front(head);
            bpf_spin_unlock(lock);
            let Some(pf) = n else {
                return 3;
            };
            let data = i64::from(pf.data);
            if data.cast_unsigned() != 200 - i - 1 {
                bpf_obj_drop(pf.cast());
                return 4;
            }
            bpf_spin_lock(lock);
            bpf_list_push_back(head, pf);
            bpf_spin_unlock(lock);
            i += 1;
        }
        if leave_in_map {
            return 0;
        }
        let mut i: i32 = 0;
        while i < 200 {
            bpf_spin_lock(lock);
            let n = bpf_list_pop_back(head);
            bpf_spin_unlock(lock);
            let Some(pf) = n else {
                return 5;
            };
            if pf.data != i {
                bpf_obj_drop(pf.cast());
                return 6;
            }
            bpf_obj_drop(pf.cast());
            i += 1;
        }
        bpf_spin_lock(lock);
        let n = bpf_list_pop_back(head);
        bpf_spin_unlock(lock);
        if let Some(n) = n {
            bpf_obj_drop(n.cast());
            return 7;
        }
        bpf_spin_lock(lock);
        let n = bpf_list_pop_front(head);
        bpf_spin_unlock(lock);
        if let Some(n) = n {
            bpf_obj_drop(n.cast());
            return 8;
        }
        0
    }

    #[inline(always)]
    fn list_in_list(
        foo_id: u64,
        bar_id: u64,
        lock: *mut u8,
        head: *mut FooHead,
        leave_in_map: bool,
    ) -> u64 {
        let Some(f) = bpf_obj_new(foo_id) else {
            return 2;
        };
        let f = f.cast::<Foo>();
        let mut i: i32 = 0;
        while i < 8 {
            let Some(b) = bpf_obj_new(bar_id) else {
                bpf_obj_drop(f.cast());
                return 3;
            };
            let b = b.cast::<Bar>();
            store32(
                b.as_ptr().cast_mut().cast(),
                24,
                u64::from(i.cast_unsigned()),
            );
            bpf_spin_lock(member!(f.as_ptr().cast_mut(), Foo, lock).cast());
            bpf_list_push_back(member!(f.as_ptr().cast_mut(), Foo, head), b);
            bpf_spin_unlock(member!(f.as_ptr().cast_mut(), Foo, lock).cast());
            i += 1;
        }
        bpf_spin_lock(lock);
        store32(f.as_ptr().cast_mut().cast(), 44, 42);
        bpf_list_push_front(head, f);
        bpf_spin_unlock(lock);
        if leave_in_map {
            return 0;
        }
        bpf_spin_lock(lock);
        let n = bpf_list_pop_front(head);
        bpf_spin_unlock(lock);
        let Some(f) = n else {
            return 4;
        };
        if f.data != 42 {
            bpf_obj_drop(f.cast());
            return 5;
        }
        let mut i: i32 = 0;
        while i < 8 {
            bpf_spin_lock(member!(f.as_ptr().cast_mut(), Foo, lock).cast());
            let n =
                bpf_list_pop_front(member!(f.as_ptr().cast_mut(), Foo, head));
            bpf_spin_unlock(member!(f.as_ptr().cast_mut(), Foo, lock).cast());
            let Some(b) = n else {
                bpf_obj_drop(f.cast());
                return 6;
            };
            if b.data != i {
                bpf_obj_drop(f.cast());
                bpf_obj_drop(b.cast());
                return 7;
            }
            bpf_obj_drop(b.cast());
            i += 1;
        }
        bpf_spin_lock(member!(f.as_ptr().cast_mut(), Foo, lock).cast());
        let n = bpf_list_pop_front(member!(f.as_ptr().cast_mut(), Foo, head));
        bpf_spin_unlock(member!(f.as_ptr().cast_mut(), Foo, lock).cast());
        if let Some(n) = n {
            bpf_obj_drop(f.cast());
            bpf_obj_drop(n.cast());
            return 8;
        }
        bpf_obj_drop(f.cast());
        0
    }

    #[inline(always)]
    fn test_list_push_pop(
        foo_id: u64,
        lock: *mut u8,
        head: *mut FooHead,
    ) -> u64 {
        let ret = list_push_pop(foo_id, lock, head, false);
        if ret != 0 {
            return ret;
        }
        list_push_pop(foo_id, lock, head, true)
    }

    #[inline(always)]
    fn test_list_push_pop_multiple(
        foo_id: u64,
        lock: *mut u8,
        head: *mut FooHead,
    ) -> u64 {
        let ret = list_push_pop_multiple(foo_id, lock, head, false);
        if ret != 0 {
            return ret;
        }
        list_push_pop_multiple(foo_id, lock, head, true)
    }

    #[inline(always)]
    fn test_list_in_list(
        foo_id: u64,
        bar_id: u64,
        lock: *mut u8,
        head: *mut FooHead,
    ) -> u64 {
        let ret = list_in_list(foo_id, bar_id, lock, head, false);
        if ret != 0 {
            return ret;
        }
        list_in_list(foo_id, bar_id, lock, head, true)
    }

    #[inline(always)]
    fn clear_list(lock: *mut u8, head: *mut FooHead) -> u64 {
        let mut i = 0;
        while i < 256 {
            bpf_spin_lock(lock);
            let n = bpf_list_pop_front(head);
            bpf_spin_unlock(lock);
            let Some(n) = n else {
                return 0;
            };
            bpf_obj_drop(n.cast());
            i += 1;
        }
        1
    }

    #[inline(never)]
    fn clear_map_list(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        value: Option<&mut MapValue>,
    ) -> u64 {
        sleepable();
        let Some(v) = value else {
            return 1;
        };
        clear_list((&raw mut v.lock).cast(), &raw mut v.head)
    }

    #[inline(never)]
    fn clear_inner_map_list(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        map: Option<&u8>,
        value: Option<&mut MapValue>,
    ) -> u64 {
        sleepable();
        if map.is_none() {
            return 1;
        }
        let Some(v) = value else {
            return 1;
        };
        clear_list((&raw mut v.lock).cast(), &raw mut v.head)
    }

    #[inline(never)]
    fn clear_global_list(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        glock: &mut [u8; 4],
        ghead: &mut FooHead,
    ) -> u64 {
        sleepable();
        clear_list(glock.as_mut_ptr(), ghead)
    }

    #[inline(never)]
    fn clear_global_nested_list(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        ghead_nested: &mut HeadNested,
    ) -> u64 {
        sleepable();
        clear_list(
            (&raw mut ghead_nested.inner.lock).cast(),
            &raw mut ghead_nested.inner.head,
        )
    }

    #[inline(never)]
    fn clear_global_array_list(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        glock_c: &mut [u8; 4],
        ghead_array: &mut [FooHead; 2],
        ghead_array_one: &mut [FooHead; 1],
    ) -> u64 {
        sleepable();
        let glock_c = glock_c.as_mut_ptr();
        let ret = clear_list(glock_c, &raw mut ghead_array[0]);
        if ret != 0 {
            return ret;
        }
        let ret = clear_list(glock_c, &raw mut ghead_array[1]);
        if ret != 0 {
            return ret;
        }
        clear_list(glock_c, &raw mut ghead_array_one[0])
    }

    #[inline(never)]
    fn map_list_push_pop(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        foo_id: u64,
        value: Option<&mut MapValue>,
    ) -> u64 {
        let Some(v) = value else {
            return 1;
        };
        test_list_push_pop(foo_id, (&raw mut v.lock).cast(), &raw mut v.head)
    }

    #[inline(never)]
    fn inner_map_list_push_pop(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        foo_id: u64,
        map: Option<&u8>,
        value: Option<&mut MapValue>,
    ) -> u64 {
        if map.is_none() {
            return 1;
        }
        let Some(v) = value else {
            return 1;
        };
        test_list_push_pop(foo_id, (&raw mut v.lock).cast(), &raw mut v.head)
    }

    #[inline(never)]
    fn global_list_push_pop(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        foo_id: u64,
        glock: &mut [u8; 4],
        ghead: &mut FooHead,
    ) -> u64 {
        test_list_push_pop(foo_id, glock.as_mut_ptr(), ghead)
    }

    #[inline(never)]
    fn global_list_push_pop_nested(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        foo_id: u64,
        ghead_nested: &mut HeadNested,
    ) -> u64 {
        test_list_push_pop(
            foo_id,
            (&raw mut ghead_nested.inner.lock).cast(),
            &raw mut ghead_nested.inner.head,
        )
    }

    #[inline(never)]
    fn global_list_array_push_pop(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        foo_id: u64,
        glock_c: &mut [u8; 4],
        ghead_array: &mut [FooHead; 2],
        ghead_array_one: &mut [FooHead; 1],
    ) -> u64 {
        let glock_c = glock_c.as_mut_ptr();
        let r = test_list_push_pop(foo_id, glock_c, &raw mut ghead_array[0]);
        if r != 0 {
            return r;
        }
        let r = test_list_push_pop(foo_id, glock_c, &raw mut ghead_array[1]);
        if r != 0 {
            return r;
        }
        test_list_push_pop(foo_id, glock_c, &raw mut ghead_array_one[0])
    }

    #[inline(never)]
    fn map_list_push_pop_multiple(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        foo_id: u64,
        value: Option<&mut MapValue>,
    ) -> u64 {
        let Some(v) = value else {
            return 1;
        };
        test_list_push_pop_multiple(
            foo_id,
            (&raw mut v.lock).cast(),
            &raw mut v.head,
        )
    }

    #[inline(never)]
    fn inner_map_list_push_pop_multiple(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        foo_id: u64,
        map: Option<&u8>,
        value: Option<&mut MapValue>,
    ) -> u64 {
        if map.is_none() {
            return 1;
        }
        let Some(v) = value else {
            return 1;
        };
        test_list_push_pop_multiple(
            foo_id,
            (&raw mut v.lock).cast(),
            &raw mut v.head,
        )
    }

    #[inline(never)]
    fn global_list_push_pop_multiple(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        foo_id: u64,
        glock: &mut [u8; 4],
        ghead: &mut FooHead,
    ) -> u64 {
        let glock = glock.as_mut_ptr();
        let ghead = ptr::from_mut(ghead);
        let ret = list_push_pop_multiple(foo_id, glock, ghead, false);
        if ret != 0 {
            return ret;
        }
        list_push_pop_multiple(foo_id, glock, ghead, true)
    }

    #[inline(never)]
    fn map_list_in_list(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        foo_id: u64,
        bar_id: u64,
        value: Option<&mut MapValue>,
    ) -> u64 {
        let Some(v) = value else {
            return 1;
        };
        test_list_in_list(
            foo_id,
            bar_id,
            (&raw mut v.lock).cast(),
            &raw mut v.head,
        )
    }

    #[inline(never)]
    fn inner_map_list_in_list(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        foo_id: u64,
        bar_id: u64,
        map: Option<&u8>,
        value: Option<&mut MapValue>,
    ) -> u64 {
        if map.is_none() {
            return 1;
        }
        let Some(v) = value else {
            return 1;
        };
        test_list_in_list(
            foo_id,
            bar_id,
            (&raw mut v.lock).cast(),
            &raw mut v.head,
        )
    }

    #[inline(never)]
    fn global_list_in_list(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        foo_id: u64,
        bar_id: u64,
        glock: &mut [u8; 4],
        ghead: &mut FooHead,
    ) -> u64 {
        test_list_in_list(foo_id, bar_id, glock.as_mut_ptr(), ghead)
    }

    pending!(
        clear_map_list,
        clear_inner_map_list,
        clear_global_list,
        clear_global_nested_list,
        clear_global_array_list,
        map_list_push_pop,
        inner_map_list_push_pop,
        global_list_push_pop,
        global_list_push_pop_nested,
        global_list_array_push_pop,
        map_list_push_pop_multiple,
        inner_map_list_push_pop_multiple,
        global_list_push_pop_multiple,
        map_list_in_list,
        inner_map_list_in_list,
        global_list_in_list,
        => [LinuxSafe, XDP]
    );
};

/// `progs/rbtree.c:10` to `:321`, the programs `rbtree__open_and_load`
/// loads together, on `struct node_data` (`key` 0, `data` 8, `node` 16, all
/// `long` but the node) and `less`, which stores 1 into the global
/// `less_callback_ran` and compares the keys: `__add_three` adds new nodes
/// of keys 5 and 1 in one region and of key 3 in a second, returning 1, 2
/// or 3 at a null allocation, into `groot` under `glock` (`.data.A`) or into
/// `groot_nested.inner.root` under `groot_nested.inner.glock` (`.data.B`,
/// `glock` 0 and `root` 8); `rbtree_add_and_remove` adds nodes of keys 5 and
/// 3, removes the first, stores its key into `removed_key` and drops it;
/// `rbtree_add_and_remove_array` allocates six nodes of keys `i * 2 + j`,
/// adds two into each of `groot_array[0]`, `groot_array[1]` and
/// `groot_array_one[0]`, removes the first of each and checks the keys 0, 2
/// and 4, dropping every node it holds at a null allocation;
/// `rbtree_first_and_remove` adds nodes of keys 3, 5 and 1, stores the
/// `data` of `bpf_rbtree_first` into `first_data[0]`, removes that node,
/// stores its key and drops it, then stores the `data` of the new first
/// node into `first_data[1]`; and `rbtree_api_release_aliasing` adds one
/// node, takes `bpf_rbtree_first` twice, removes both answers and drops the
/// answers that stand non-null past the unlock. `prog_tests/rbtree.c`
/// states `ASSERT_OK_PTR(rbtree__open_and_load())` with the return value 0
/// of each program it runs: the kernel loads the six programs.
const _: () = {
    /// `struct node_data` (`progs/rbtree.c`, 48 bytes): `key` 0, `data` 8,
    /// `node` 16.
    #[repr(C)]
    struct NodeData {
        key: i64,
        data: i64,
        node: BpfRbNode,
    }

    /// The root of a tree of `struct node_data` linked through `node`
    /// (`__contains(node_data, node)`).
    type Root = BpfRbRoot<NodeData, { core::mem::offset_of!(NodeData, node) }>;

    /// `struct root_nested_inner` (`progs/rbtree.c`, 24 bytes): `glock` 0,
    /// `root` 8.
    #[repr(C)]
    struct RootNestedInner {
        glock: BpfSpinLock,
        root: Root,
    }

    /// `struct root_nested` (`progs/rbtree.c`, 24 bytes): `inner` 0.
    #[repr(C)]
    struct RootNested {
        inner: RootNestedInner,
    }

    static mut LESS_CALLBACK_RAN: i64 = -1;

    #[inline(never)]
    extern "C" fn less(a: *mut u8, b: *const u8) -> bool {
        let node_a = a.wrapping_sub(16);
        let node_b = b.wrapping_sub(16);
        let less_callback_ran = &raw mut LESS_CALLBACK_RAN;
        // SAFETY: `less_callback_ran` names the global `less_callback_ran`
        // of the program, which `less` writes alone.
        unsafe { *less_callback_ran = 1 };
        load64(node_a, 0).cast_signed() < load64(node_b, 0).cast_signed()
    }

    #[inline(always)]
    fn add_three(local_type_id: u64, root: *mut Root, lock: *mut u8) -> u64 {
        let Some(n) = bpf_obj_new(local_type_id) else {
            return 1;
        };
        let n = n.cast::<NodeData>();
        store64(n.as_ptr().cast_mut().cast(), 0, 5);
        let Some(m) = bpf_obj_new(local_type_id) else {
            bpf_obj_drop(n.cast());
            return 2;
        };
        let m = m.cast::<NodeData>();
        store64(m.as_ptr().cast_mut().cast(), 0, 1);
        bpf_spin_lock(lock);
        bpf_rbtree_add(root, n, less);
        bpf_rbtree_add(root, m, less);
        bpf_spin_unlock(lock);
        let Some(n) = bpf_obj_new(local_type_id) else {
            return 3;
        };
        let n = n.cast::<NodeData>();
        store64(n.as_ptr().cast_mut().cast(), 0, 3);
        bpf_spin_lock(lock);
        bpf_rbtree_add(root, n, less);
        bpf_spin_unlock(lock);
        0
    }

    #[inline(never)]
    fn rbtree_add_nodes(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut Root,
    ) -> u64 {
        add_three(local_type_id, groot, glock.as_mut_ptr())
    }

    #[inline(never)]
    fn rbtree_add_nodes_nested(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        groot_nested: &mut RootNested,
    ) -> u64 {
        add_three(
            local_type_id,
            &raw mut groot_nested.inner.root,
            (&raw mut groot_nested.inner.glock).cast(),
        )
    }

    #[inline(never)]
    fn rbtree_add_and_remove(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut Root,
        removed_key: &mut i64,
    ) -> u64 {
        let groot = ptr::from_mut(groot).cast::<u8>();
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 1;
        }
        store64(n, 0, 5);
        let m = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if m.is_null() {
            bpf_obj_drop(Referenced::from_raw(n.cast()));
            return 1;
        }
        store64(m, 0, 3);
        bpf_spin_lock(glock.as_mut_ptr());
        raw::bpf_rbtree_add(groot, n.wrapping_add(16), less);
        raw::bpf_rbtree_add(groot, m.wrapping_add(16), less);
        let res = raw::bpf_rbtree_remove(groot, n.wrapping_add(16))
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        bpf_spin_unlock(glock.as_mut_ptr());
        if res.is_null() {
            return 1;
        }
        let n = res.wrapping_sub(16);
        *removed_key = load64(n, 0).cast_signed();
        bpf_obj_drop(Referenced::from_raw(n.cast()));
        0
    }

    #[inline(never)]
    fn rbtree_add_and_remove_array(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot_array: &mut [Root; 2],
        groot_array_one: &mut [Root; 1],
    ) -> u64 {
        let mut nodes = [[ptr::null_mut::<u8>(); 2]; 3];
        let mut k1: i64 = -1;
        let mut k2: i64 = -1;
        let mut k3: i64 = -1;
        let groot_array = groot_array.as_mut_ptr().cast::<u8>();
        let groot_array_one = groot_array_one.as_mut_ptr().cast::<u8>();
        'err_out: {
            let mut i: usize = 0;
            while i < 3 {
                let mut j: usize = 0;
                while j < 2 {
                    nodes[i][j] = bpf_obj_new(local_type_id)
                        .map_or(ptr::null_mut(), Referenced::into_raw)
                        .cast::<u8>();
                    if nodes[i][j].is_null() {
                        break 'err_out;
                    }
                    store64(
                        nodes[i][j],
                        0,
                        u64::try_from(i * 2 + j).unwrap_or(0),
                    );
                    j += 1;
                }
                i += 1;
            }
            bpf_spin_lock(glock.as_mut_ptr());
            let mut i: usize = 0;
            while i < 2 {
                let mut j: usize = 0;
                while j < 2 {
                    raw::bpf_rbtree_add(
                        groot_array.wrapping_add(16 * i),
                        nodes[i][j].wrapping_add(16),
                        less,
                    );
                    j += 1;
                }
                i += 1;
            }
            let mut j: usize = 0;
            while j < 2 {
                raw::bpf_rbtree_add(
                    groot_array_one,
                    nodes[2][j].wrapping_add(16),
                    less,
                );
                j += 1;
            }
            let res1 = raw::bpf_rbtree_remove(
                groot_array,
                nodes[0][0].wrapping_add(16),
            )
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
            let res2 = raw::bpf_rbtree_remove(
                groot_array.wrapping_add(16),
                nodes[1][0].wrapping_add(16),
            )
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
            let res3 = raw::bpf_rbtree_remove(
                groot_array_one,
                nodes[2][0].wrapping_add(16),
            )
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
            bpf_spin_unlock(glock.as_mut_ptr());
            if !res1.is_null() {
                let n = res1.wrapping_sub(16);
                k1 = load64(n, 0).cast_signed();
                bpf_obj_drop(Referenced::from_raw(n.cast()));
            }
            if !res2.is_null() {
                let n = res2.wrapping_sub(16);
                k2 = load64(n, 0).cast_signed();
                bpf_obj_drop(Referenced::from_raw(n.cast()));
            }
            if !res3.is_null() {
                let n = res3.wrapping_sub(16);
                k3 = load64(n, 0).cast_signed();
                bpf_obj_drop(Referenced::from_raw(n.cast()));
            }
            if k1 != 0 || k2 != 2 || k3 != 4 {
                return 2;
            }
            return 0;
        }
        for row in nodes {
            for node in row {
                if !node.is_null() {
                    bpf_obj_drop(Referenced::from_raw(node.cast()));
                }
            }
        }
        1
    }

    #[inline(never)]
    fn rbtree_first_and_remove(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut Root,
        removed_key: &mut i64,
        first_data: &mut [i64; 2],
    ) -> u64 {
        let groot = ptr::from_mut(groot);
        let Some(n) = bpf_obj_new(local_type_id) else {
            return 1;
        };
        let n = n.cast::<NodeData>();
        store64(n.as_ptr().cast_mut().cast(), 0, 3);
        store64(n.as_ptr().cast_mut().cast(), 8, 4);
        let Some(m) = bpf_obj_new(local_type_id) else {
            bpf_obj_drop(n.cast());
            return 1;
        };
        let m = m.cast::<NodeData>();
        store64(m.as_ptr().cast_mut().cast(), 0, 5);
        store64(m.as_ptr().cast_mut().cast(), 8, 6);
        let Some(o) = bpf_obj_new(local_type_id) else {
            bpf_obj_drop(n.cast());
            bpf_obj_drop(m.cast());
            return 1;
        };
        let o = o.cast::<NodeData>();
        store64(o.as_ptr().cast_mut().cast(), 0, 1);
        store64(o.as_ptr().cast_mut().cast(), 8, 2);
        bpf_spin_lock(glock.as_mut_ptr());
        bpf_rbtree_add(groot, n, less);
        bpf_rbtree_add(groot, m, less);
        bpf_rbtree_add(groot, o, less);
        let o = bpf_rbtree_first(groot);
        if o.is_null() {
            bpf_spin_unlock(glock.as_mut_ptr());
            return 2;
        }
        first_data[0] = load64(o.cast::<u8>(), 8).cast_signed();
        let res = bpf_rbtree_remove(groot, o);
        bpf_spin_unlock(glock.as_mut_ptr());
        let Some(o) = res else {
            return 5;
        };
        *removed_key = o.key;
        bpf_obj_drop(o.cast());
        bpf_spin_lock(glock.as_mut_ptr());
        let o = bpf_rbtree_first(groot);
        if o.is_null() {
            bpf_spin_unlock(glock.as_mut_ptr());
            return 3;
        }
        first_data[1] = load64(o.cast::<u8>(), 8).cast_signed();
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn rbtree_api_release_aliasing(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut Root,
        first_data: &mut [i64; 2],
    ) -> u64 {
        let groot = ptr::from_mut(groot);
        let Some(n) = bpf_obj_new(local_type_id) else {
            return 1;
        };
        let n = n.cast::<NodeData>();
        store64(n.as_ptr().cast_mut().cast(), 0, 41);
        store64(n.as_ptr().cast_mut().cast(), 8, 42);
        bpf_spin_lock(glock.as_mut_ptr());
        bpf_rbtree_add(groot, n, less);
        bpf_spin_unlock(glock.as_mut_ptr());
        bpf_spin_lock(glock.as_mut_ptr());
        let o = bpf_rbtree_first(groot);
        if o.is_null() {
            bpf_spin_unlock(glock.as_mut_ptr());
            return 1;
        }
        let m = bpf_rbtree_first(groot);
        if m.is_null() {
            bpf_spin_unlock(glock.as_mut_ptr());
            return 1;
        }
        let res = bpf_rbtree_remove(groot, m);
        let res2 = bpf_rbtree_remove(groot, o);
        bpf_spin_unlock(glock.as_mut_ptr());
        if let Some(o) = res {
            first_data[0] = o.data;
            bpf_obj_drop(o.cast());
        }
        if let Some(m) = res2 {
            first_data[1] = m.data;
            bpf_obj_drop(m.cast());
        }
        0
    }

    pending!(
        rbtree_add_nodes,
        rbtree_add_nodes_nested,
        rbtree_add_and_remove,
        rbtree_add_and_remove_array,
        rbtree_first_and_remove,
        rbtree_api_release_aliasing,
        => [LinuxSafe, XDP]
    );
};

/// `progs/rbtree_btf_fail__wrong_node_type.c:13` to `:36` and
/// `progs/rbtree_btf_fail__add_wrong_type.c:10` to `:50`: a `tc` program
/// beside `groot` (`.data.A`), whose `__contains(node_data, node)` names a
/// `struct bpf_list_node` field, which the kernel ends at the BTF of the
/// map before it walks the program; and a `tc` program that adds the `node`
/// (8) of a new `struct node_data2` (`key` 0, `node` 8, `data` 40) into
/// `groot`, which holds `struct node_data` by `node` (8), with `less2`.
/// `prog_tests/rbtree.c` states
/// `ASSERT_ERR_PTR(rbtree_btf_fail__wrong_node_type__open_and_load())` and
/// `ASSERT_ERR_PTR(rbtree_btf_fail__add_wrong_type__open_and_load())`: the
/// kernel ends both loads.
const _: () = {
    #[allow(non_snake_case)]
    #[inline(never)]
    fn rbtree_api_add__wrong_node_type(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        ended()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn rbtree_api_add__add_wrong_type(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        glock: &mut [u8; 4],
    ) -> u64 {
        let Some(_n) = bpf_obj_new(local_type_id) else {
            return 1;
        };
        bpf_spin_lock(glock.as_mut_ptr());
        ended();
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    breaks!(
        rbtree_api_add__wrong_node_type,
        rbtree_api_add__add_wrong_type,
        => [LinuxSafe, XDP]
    );
};
