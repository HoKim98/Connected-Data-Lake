//! Kptrs: the pointers a map value or an allocated object holds in a field
//! its BTF marks `__kptr`, `__kptr_untrusted`, `__percpu_kptr` or `__uptr`,
//! which the kernel lets a program load at the constant offset of the field
//! with 8 bytes alone, swap through `bpf_kptr_xchg` alone where the field
//! holds a reference, and type by the BTF of the field; and the objects a
//! program allocates (`bpf_obj_new`, `bpf_percpu_obj_new`), refcounts
//! (`bpf_refcount_acquire`), links into a tree or a list and drops, whose
//! owning references the kernel requires it to release or hand on once on
//! every path.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/map_kptr_fail.c`: `size_not_bpf_dw`, `non_const_var_off`,
//!   `non_const_var_off_kptr_xchg`, `misaligned_access_write`,
//!   `misaligned_access_read`, `reject_var_off_store`, `reject_bad_type_match`,
//!   `marked_as_untrusted_or_null`, `correct_btf_id_check_size`,
//!   `inherit_untrusted_on_walk`, `reject_kptr_xchg_on_unref`,
//!   `mark_ref_as_untrusted_or_null`, `reject_untrusted_store_to_ref`,
//!   `reject_untrusted_xchg`, `reject_bad_type_xchg`,
//!   `reject_member_of_ref_xchg`, `reject_indirect_helper_access`,
//!   `reject_indirect_global_func_access`, `kptr_xchg_ref_state`,
//!   `kptr_xchg_possibly_null`, `reject_scalar_store_to_kptr`, "reject
//!   imprecise scalar store to kptr after state pruning".
//! - `verifier/map_kptr.c`: "map_kptr: BPF_ST imm != 0", "map_kptr: size !=
//!   bpf_size_to_bytes(BPF_DW)", "map_kptr: map_value non-const var_off",
//!   "map_kptr: bpf_kptr_xchg non-const var_off", "map_kptr: unaligned boundary
//!   load/store", "map_kptr: reject var_off != 0", "map_kptr: unref: reject
//!   btf_struct_ids_match == false", "map_kptr: unref: loaded pointer marked as
//!   untrusted", "map_kptr: unref: correct in kernel type size", "map_kptr:
//!   unref: inherit PTR_UNTRUSTED on struct walk", "map_kptr: unref: no
//!   reference state created", "map_kptr: unref: bpf_kptr_xchg rejected",
//!   "map_kptr: ref: loaded pointer marked as untrusted", "map_kptr: ref:
//!   reject off != 0", "map_kptr: ref: reference state created and released on
//!   xchg", "map_kptr: ref: reject STX", "map_kptr: ref: reject ST", "map_kptr:
//!   reject helper access to kptr".
//! - `progs/local_kptr_stash_fail.c`: `stash_rb_nodes`, `drop_rb_node_off`.
//! - `progs/percpu_alloc_fail.c`: `test_array_map_1` to `test_array_map_5`,
//!   `reject_kernel_ptr_into_percpu_kptr`,
//!   `reject_plain_alloc_into_percpu_kptr`, `test_array_map_6` to
//!   `test_array_map_8`.
//! - `progs/uptr_failure.c`: `uptr_write`, `uptr_write_nested`,
//!   `uptr_no_null_check`, `uptr_kptr_xchg`, `uptr_obj_new`.
//! - `progs/refcounted_kptr_fail.c`: `rbtree_refcounted_node_ref_escapes`,
//!   `refcount_acquire_maybe_null`, `refcount_acquire_non_object`,
//!   `refcount_acquire_rcu_map_kptr_unchecked_drop`,
//!   `rbtree_remove_after_rcu_unlock`, `refcount_acquire_after_rcu_unlock`,
//!   `graph_kptr_after_spin_unlock`,
//!   `rbtree_refcounted_node_ref_escapes_owning_input`,
//!   `refcount_acquire_list_node_offset`,
//!   `rbtree_fail_sleepable_lock_across_rcu`.
//! - `progs/refcounted_kptr.c`: the eight `INSERT_READ_BOTH` programs
//!   ("insert_read_both: remove from tree + list" to
//!   "insert_read_both_list_first: remove from list"), the two
//!   `INSERT_DOUBLE_READ_AND_DEL` programs, the two `INSERT_STASH_READ`
//!   programs, `list_empty_test`, `list_is_edge_test1` to `list_is_edge_test3`,
//!   `list_del_test1` to `list_del_test3`, `list_add_test1`, `list_add_test2`,
//!   `list_push_back_uninit_head`, `list_del_without_lock_fail`,
//!   `list_add_without_lock_fail`, `rbtree_refcounted_node_ref_escapes`,
//!   `rbtree_refcounted_node_ref_escapes_owning_input`,
//!   `refcount_acquire_owning_input_no_null_check`,
//!   `refcount_acquire_rcu_map_kptr_null_checked`,
//!   `rbtree_wrong_owner_remove_fail_a1`, `rbtree_wrong_owner_remove_fail_b`,
//!   `rbtree_wrong_owner_remove_fail_a2`, `rbtree_sleepable_rcu`,
//!   `rbtree_sleepable_rcu_no_explicit_rcu_lock`, `percpu_hash_refcount_leak`,
//!   `clear_percpu_hash_kptr`, `check_percpu_hash_refcount`; a program without
//!   a verdict annotation takes the success the loader takes by default.
//! - `progs/map_kptr.c`, with the verdict `prog_tests/map_kptr.c` states on its
//!   `__open_and_load`: `test_map_kptr`, `test_cgrp_map_kptr`,
//!   `test_task_map_kptr`, `test_inode_map_kptr`, `test_sk_map_kptr`,
//!   `test_map_in_map_kptr`, `test_map_kptr_ref1` to `test_map_kptr_ref3`,
//!   `count_ref`, `test_array_map_update_kptr`, `test_hash_map_update_kptr`,
//!   `test_hash_malloc_map_update_kptr`, `test_ls_map_kptr_ref1`,
//!   `test_ls_map_kptr_ref2`, `test_ls_map_kptr_ref_del`.
//! - `progs/local_kptr_stash.c`, with the verdict
//!   `prog_tests/local_kptr_stash.c` states on its `__open_and_load`:
//!   `stash_rb_nodes`, `stash_plain`, `stash_local_with_root`,
//!   `unstash_rb_node`, `stash_test_ref_kfunc`,
//!   `refcount_acquire_without_unstash`, `stash_refcounted_node`.
//! - `progs/kptr_xchg_inline.c`, with the verdict
//!   `prog_tests/kptr_xchg_inline.c` states on its `__open_and_load`:
//!   `kptr_xchg_inline`.
//! - `progs/map_kptr_race.c`, with the verdict `prog_tests/map_kptr_race.c`
//!   states on its loads: `test_htab_leak`, `test_percpu_htab_leak`,
//!   `test_sk_ls_leak`, `map_put`, `htab_map_free`, `sk_map_free`, `count_ref`.
//! - `progs/percpu_alloc_array.c` and
//!   `progs/percpu_alloc_cgrp_local_storage.c`, with the verdicts
//!   `prog_tests/percpu_alloc.c` states on their loads: `test_array_map_1` to
//!   `test_array_map_4`, `test_array_map_10`, `cgroup_egress`;
//!   `test_cgrp_local_storage_1` to `test_cgrp_local_storage_3`.
//! - `progs/task_ls_uptr.c` and `progs/uptr_update_failure.c`, with the
//!   verdicts `prog_tests/task_local_storage.c` states on their
//!   `__open_and_load`: `on_enter`; `not_used`. `progs/uptr_map_failure.c`
//!   holds maps alone, whose creation the same file ends at `bpf_map_create`.
//! - `progs/local_storage.c`, with the verdict
//!   `prog_tests/test_local_storage.c` states on its `__open_and_load`:
//!   `unlink_hook`, `inode_rename`, `socket_bind`, `socket_post_create`,
//!   `exec`.
//! - `progs/task_local_storage.c`, `progs/task_local_storage_exit_creds.c`,
//!   `progs/task_ls_recursion.c` and `progs/task_storage_nodeadlock.c`, with
//!   the verdicts `prog_tests/task_local_storage.c` states on their
//!   `__open_and_load`: `on_enter`, `on_exit`, `fexit_update`,
//!   `trace_exit_creds`, `on_update`, `on_enter`, `socket_post_create`.
//! - `progs/cgrp_ls_attach_cgroup.c`, `progs/cgrp_ls_recursion.c` and
//!   `progs/cgrp_ls_tp_btf.c`, with the verdicts
//!   `prog_tests/cgrp_local_storage.c` states on their `__open_and_load`:
//!   `set_cookie`, `update_cookie_sockops`, `update_cookie_tracing`,
//!   `on_update`, `on_enter`, `on_enter`, `on_exit`.
//! - `progs/sk_storage_omem_uncharge.c`, `progs/bench_local_storage_create.c`,
//!   `progs/local_storage_rcu_tasks_trace_bench.c` and
//!   `progs/rcu_tasks_trace_gp.c`, with the verdicts
//!   `prog_tests/sk_storage_omem_uncharge.c`, `prog_tests/map_kptr.c`,
//!   `benchs/bench_local_storage_create.c` and
//!   `benchs/bench_local_storage_rcu_tasks_trace.c` state on their
//!   `__open_and_load`: `bpf_sk_storage_free`, `inet6_sock_destruct`,
//!   `sched_process_fork`, `socket_post_create`, `get_local`, `pregp_step`,
//!   `postgp`, `call_rcu_tasks_trace`.
//! - `progs/preempted_bpf_ma_op.c` and `progs/bpf_ma_ttrace.c`, with the
//!   verdicts `prog_tests/preempted_bpf_ma_op.c` and
//!   `prog_tests/bpf_ma_ttrace.c` state on their `__open_and_load`: `test0` to
//!   `test3`, `check_ttrace`.
//! - `progs/test_bpf_ma.c`, with the verdict `prog_tests/test_bpf_ma.c` states
//!   on `test_bpf_ma__load` for each autoloaded program:
//!   `test_batch_alloc_free`, `test_free_through_map_free`,
//!   `test_batch_percpu_alloc_free`, `test_percpu_free_through_map_free`.
//! - `progs/test_task_local_data.c` with `progs/task_local_data.bpf.h`, with
//!   the verdict `prog_tests/test_task_local_data.c` states on its
//!   `__open_and_load`: `task_main`.
//!
//! The value of `array_map` of `progs/map_kptr_fail.c` reads as the 32 bytes
//! of its `struct map_value` (`buf` 0, `unref_ptr` 8, `ref_ptr` 16,
//! `ref_memb_ptr` 24), and the value of the `map_kptr` of `test_verifier.c`
//! as the 24 bytes of `struct btf_ptr` (the `__kptr_untrusted` field 0, the
//! `__kptr` fields 8 and 16). `struct prog_test_ref_kfunc` holds `a` 0, `b`
//! 4, `memb` 8, `next` 16 and `cnt` 24 in 32 bytes. A program whose local
//! functions look a map up reads each lookup as the foreign
//! [`bpf_map_lookup_elem`] on the map and the key the program writes.

use core::{mem::MaybeUninit, ptr};

use super::*;

/// `*(u64 *)(base + off) = value` of a scalar into a kptr field: the kernel
/// admits the scalar it knows as 0 alone (`BPF_ST imm must be 0`, `invalid
/// kptr access, R7 type=scalar`), so the store ends wherever `value` stands
/// at another number.
#[inline(always)]
fn store_kptr_scalar(base: *mut u8, off: isize, value: u64) {
    if value != 0 {
        ended();
    }
    store64(base, off, value);
}

/// `*(u32 *)(pointer + off)` through an untrusted pointer: the probe load
/// of 4 bytes the kernel translates it to, zero where the address faults.
#[inline(always)]
fn probe32<T>(pointer: *const T, off: isize) -> u64 {
    let mut word = 0_u32;
    bpf_probe_read_kernel(
        ptr::from_mut(&mut word).cast(),
        4,
        pointer.cast::<u8>().wrapping_offset(off),
    );
    u64::from(word)
}

/// `*(u64 *)(pointer + off)` through an untrusted pointer: the probe load
/// of 8 bytes the kernel translates it to, zero where the address faults.
#[inline(always)]
fn probe64<T>(pointer: *const T, off: isize) -> u64 {
    let mut word = 0_u64;
    bpf_probe_read_kernel(
        ptr::from_mut(&mut word).cast(),
        8,
        pointer.cast::<u8>().wrapping_offset(off),
    );
    word
}

/// The `int` that `ctx->protocol` (16) of `struct __sk_buff` answers.
#[inline(always)]
fn protocol<const PROG_TYPE: u32, const EXPECTED_ATTACH_TYPE: u32>(
    context: &SkBuff<PROG_TYPE, EXPECTED_ATTACH_TYPE>,
) -> i32 {
    low32(load32(ptr::from_ref(context).cast::<u8>(), 16)).cast_signed()
}

/// `struct map_value` (`progs/map_kptr_fail.c:9`, 32 bytes): `buf` 0, the
/// untrusted kptr `unref_ptr` 8 and the referenced kptrs `ref_ptr` 16 and
/// `ref_memb_ptr` 24, the value BTF of `array_map`.
#[repr(C)]
struct MapKptrFailValue {
    buf: [u8; 8],
    unref_ptr: KptrUntrusted<kernel::ProgTestRefKfunc>,
    ref_ptr: Kptr<kernel::ProgTestRefKfunc>,
    ref_memb_ptr: Kptr<kernel::ProgTestMember>,
}

/// `progs/map_kptr_fail.c:23` to `:104`, the accesses of the kptr fields
/// themselves: past the null check of the lookup of `array_map`, a 4-byte
/// store of 0 at `unref_ptr` (8); an 8-byte store of 0 at `v + id`, and
/// `bpf_kptr_xchg(v + id, NULL)`, for `id = ctx->protocol` checked into `4`
/// to `12`; an 8-byte store of `NULL` at `v + 7`; and the return of the 8
/// bytes at `v + 1`. `SEC("?tc")` with `__failure` and `__msg("kptr access
/// size must be BPF_DW")`, `__msg("kptr access cannot have variable
/// offset")`, `__msg("R1 doesn't have constant offset. kptr has to be")`,
/// `__msg("kptr access misaligned expected=8 off=7")` and `__msg("kptr
/// access misaligned expected=8 off=1")`: the kernel ends the five loads.
const _: () = {
    #[inline(never)]
    fn size_not_bpf_dw(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        ended();
        0
    }

    #[inline(never)]
    fn non_const_var_off(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        let id = protocol(context);
        if !(4..=12).contains(&id) {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn non_const_var_off_kptr_xchg(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        let id = protocol(context);
        if !(4..=12).contains(&id) {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn misaligned_access_write(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        ended();
        0
    }

    #[inline(never)]
    fn misaligned_access_read(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        ended()
    }

    breaks!(
        size_not_bpf_dw,
        non_const_var_off,
        non_const_var_off_kptr_xchg,
        misaligned_access_write,
        misaligned_access_read,
        => [LinuxSafe, XDP]
    );
};

/// `progs/map_kptr_fail.c:106` to `:232`, the pointers a load of a kptr
/// field answers: `unref_ptr` (8) past its null check moved by `id * 32` for
/// `id = ctx->protocol` checked into `4` to `12`, or by 4 bytes, then stored
/// back into `unref_ptr`; `unref_ptr` handed to `bpf_this_cpu_ptr`; a 4-byte
/// load at `sizeof(struct prog_test_ref_kfunc)` (32) of `unref_ptr`; the
/// `next` (16) of `unref_ptr` handed to `bpf_this_cpu_ptr`; `&v->unref_ptr`
/// handed to `bpf_kptr_xchg`; and `ref_ptr` (16) handed to
/// `bpf_this_cpu_ptr`. `SEC("?tc")` with `__failure` and `__msg("variable
/// untrusted_ptr_ access var_off=(0x0; 0x1e0)")`, `__msg("invalid kptr
/// access, R1 type=untrusted_ptr_prog_test_ref_kfunc")`, `__msg("R1
/// type=untrusted_ptr_or_null_ expected=percpu_ptr_")`, `__msg("access
/// beyond struct prog_test_ref_kfunc at off 32 size 4")`, `__msg("R1
/// type=untrusted_ptr_ expected=percpu_ptr_")`, `__msg("off=8 kptr isn't
/// referenced kptr")` and `__msg("R1 type=rcu_ptr_or_null_
/// expected=percpu_ptr_")`: the kernel ends the seven loads.
const _: () = {
    #[inline(never)]
    fn reject_var_off_store(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let unref_ptr = load_kptr(ptr::from_ref(v).cast::<u8>(), 8);
        if unref_ptr.is_null() {
            return 0;
        }
        let id = protocol(context);
        if !(4..=12).contains(&id) {
            return 0;
        }
        let _unref_ptr =
            unref_ptr.wrapping_add(offset(u64::from(id.cast_unsigned())) * 32);
        ended();
        0
    }

    #[inline(never)]
    fn reject_bad_type_match(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let unref_ptr = load_kptr(ptr::from_ref(v).cast::<u8>(), 8);
        if unref_ptr.is_null() {
            return 0;
        }
        let _unref_ptr = unref_ptr.wrapping_add(4);
        ended();
        0
    }

    #[inline(never)]
    fn marked_as_untrusted_or_null(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let _r1 = load_kptr(ptr::from_ref(v).cast::<u8>(), 8);
        ended();
        0
    }

    #[inline(never)]
    fn correct_btf_id_check_size(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let p = load_kptr(ptr::from_ref(v).cast::<u8>(), 8);
        if p.is_null() {
            return 0;
        }
        ended()
    }

    #[inline(never)]
    fn inherit_untrusted_on_walk(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let unref_ptr = load_kptr(ptr::from_ref(v).cast::<u8>(), 8);
        if unref_ptr.is_null() {
            return 0;
        }
        let _unref_ptr = probe64(unref_ptr, 16);
        ended();
        0
    }

    #[inline(never)]
    fn reject_kptr_xchg_on_unref(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        ended();
        0
    }

    #[inline(never)]
    fn mark_ref_as_untrusted_or_null(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let _r1 = load_kptr(ptr::from_ref(v).cast::<u8>(), 16);
        ended();
        0
    }

    breaks!(
        reject_var_off_store,
        reject_bad_type_match,
        marked_as_untrusted_or_null,
        correct_btf_id_check_size,
        inherit_untrusted_on_walk,
        reject_kptr_xchg_on_unref,
        mark_ref_as_untrusted_or_null,
        => [LinuxSafe, XDP]
    );
};

/// `progs/map_kptr_fail.c:234` to `:345`, the referenced field `ref_ptr`
/// (16) and the helpers over the value: the load of `ref_ptr` past its null
/// check stored back into it, or handed back to `bpf_kptr_xchg(&v->ref_ptr,
/// p)`; the reference `bpf_kfunc_call_test_acquire(&(unsigned long){0})`
/// answers, past its null check, handed itself, or its `memb` (8), to
/// `bpf_kptr_xchg(&v->ref_memb_ptr, ...)` (24); `bpf_get_current_comm(v,
/// sizeof(v->buf) + 1)` in a `syscall` program; and the global function
/// `write_func(int *p)`, which stores 42 through `p` past its null check,
/// called on `v + 5`. `SEC("?tc")` and `SEC("?syscall")` with `__failure`
/// and `__msg("store to referenced kptr disallowed")`, `__msg("release
/// helper bpf_kptr_xchg expects referenced PTR_TO_BTF_ID passed to R2")`,
/// `__msg("invalid kptr access, R2 type=trusted_ptr_prog_test_ref_kfunc
/// expected=ptr_prog_test_member")`, `__msg("invalid kptr access, R2
/// type=trusted_ptr_prog_test_ref_kfunc")` and `__msg("kptr cannot be
/// accessed indirectly by helper")` (twice): the kernel ends the six loads.
const _: () = {
    #[inline(never)]
    fn reject_untrusted_store_to_ref(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let p = load_kptr(ptr::from_ref(v).cast::<u8>(), 16);
        if p.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn reject_untrusted_xchg(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let p = load_kptr(ptr::from_ref(v).cast::<u8>(), 16);
        if p.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn reject_bad_type_xchg(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        let mut scalar: u64 = 0;
        let Some(_ref_ptr) = bpf_kfunc_call_test_acquire(&raw mut scalar)
        else {
            return 0;
        };
        ended();
        0
    }

    #[inline(never)]
    fn reject_member_of_ref_xchg(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        let mut scalar: u64 = 0;
        let ref_ptr = bpf_kfunc_call_test_acquire(&raw mut scalar)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if ref_ptr.is_null() {
            return 0;
        }
        let _memb = ref_ptr.wrapping_add(8);
        ended();
        0
    }

    #[inline(never)]
    fn reject_indirect_helper_access(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        sleepable();
        let Some(_v) = v else {
            return 0;
        };
        ended();
        0
    }

    #[inline(never)]
    fn write_func(p: *mut i32) -> i32 {
        global();
        if p.is_null() {
            return 0;
        }
        store32(p.cast(), 0, 42);
        42
    }

    #[inline(never)]
    fn reject_indirect_global_func_access(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        ended();
        u64::from(
            write_func(ptr::from_mut(v).cast::<u8>().wrapping_add(5).cast())
                .cast_unsigned(),
        )
    }

    breaks!(
        reject_untrusted_store_to_ref,
        reject_untrusted_xchg,
        reject_bad_type_xchg,
        reject_member_of_ref_xchg,
        reject_indirect_helper_access,
        reject_indirect_global_func_access,
        => [LinuxSafe, XDP]
    );
};

/// `progs/map_kptr_fail.c:347` to `:447`, the references `bpf_kptr_xchg`
/// moves and the scalars stored into a kptr: the reference
/// `bpf_kfunc_call_test_acquire` answers, past its null check, swapped into
/// `ref_ptr` (16) and the answer of the swap dropped; the same reference
/// swapped before its null check and the answer released past its null
/// check; `0xBADC0DE` stored into `unref_ptr` (8); and the asm program that
/// stores into `unref_ptr` the 0 or the `0x4141414141414141` its two paths
/// set in `r7` past ten `r5 = 1` each, chosen by the 8 bytes at offset 0 of
/// the value. `SEC("?tc")` with `__failure` and `__msg("Unreleased reference
/// id=4 alloc_insn=")`, `__msg("Possibly NULL pointer passed to helper
/// R2")`, `__msg("BPF_ST imm must be 0 when storing to kptr at off=8")` (the
/// `BPF_ST` the compiler emits under `__BPF_FEATURE_ST`) and
/// `__msg("invalid kptr access, R7 type=scalar")`: the kernel ends the four
/// loads.
const _: () = {
    #[inline(never)]
    fn kptr_xchg_ref_state(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let mut scalar: u64 = 0;
        let Some(p) = bpf_kfunc_call_test_acquire(&raw mut scalar) else {
            return 0;
        };
        let _old = bpf_kptr_xchg(&raw mut v.ref_ptr, Some(p));
        0
    }

    #[inline(never)]
    fn kptr_xchg_possibly_null(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let mut scalar: u64 = 0;
        let p = bpf_kfunc_call_test_acquire(&raw mut scalar)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        let p = raw::bpf_kptr_xchg(
            ptr::from_mut(v).cast::<u8>().wrapping_add(16),
            p,
        );
        if !p.is_null() {
            bpf_kfunc_call_test_release(Referenced::from_raw(p.cast()));
        }
        0
    }

    #[inline(never)]
    fn reject_scalar_store_to_kptr(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        store_kptr_scalar(ptr::from_mut(v).cast::<u8>(), 8, 0xBADC0DE);
        0
    }

    #[inline(never)]
    fn reject_imprecise_scalar_store_to_kptr(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut MapKptrFailValue>,
    ) -> u64 {
        let _key: u32 = 0;
        if let Some(r0) = value {
            let r6 = ptr::from_mut(r0).cast::<u8>();
            let r9 = load64(r6, 0);
            let r7: u64 = if r9 == 0 {
                rept!([0 1 0 1]
                    let _r5: u64 = 1;
                );
                0
            } else {
                rept!([0 1 0 1]
                    let _r5: u64 = 1;
                );
                0x4141414141414141
            };
            store_kptr_scalar(r6, 8, r7);
        }
        0
    }

    breaks!(
        kptr_xchg_ref_state,
        kptr_xchg_possibly_null,
        reject_scalar_store_to_kptr,
        reject_imprecise_scalar_store_to_kptr,
        => [LinuxSafe, XDP]
    );
};

/// `struct btf_ptr` of `create_map_kptr` (`test_verifier.c:730` to `:734`, 24
/// bytes), the value BTF of `map_kptr`: the untrusted kptr of `struct
/// prog_test_ref_kfunc` at 0, the referenced kptr of `struct
/// prog_test_ref_kfunc` at 8 and the referenced kptr of `struct
/// prog_test_member` at 16, the three members the BTF names `ptr`.
#[repr(C)]
struct BtfPtr {
    ptr_0: KptrUntrusted<kernel::ProgTestRefKfunc>,
    ptr_8: Kptr<kernel::ProgTestRefKfunc>,
    ptr_16: Kptr<kernel::ProgTestMember>,
}

/// `verifier/map_kptr.c:1` to `:155`, the accesses of the kptr fields of a
/// `sched_cls` program: past `*(u32 *)(r10 - 4) = 0` and the null check of
/// the lookup of `map_kptr`, an 8-byte `BPF_ST` of 1, and a 4-byte `BPF_ST`
/// of 0, at offset 0; the 8 bytes at `r3 + r2` and `bpf_kptr_xchg(r3 + r2,
/// 0)`, where `r2` is the 4-byte `a` of the untrusted kptr at offset 0 past
/// its null check, kept at most 4; an 8-byte `BPF_ST` of 0 at `r0 + 7`; and
/// the untrusted kptr moved by that `r2` and stored back at offset 0.
/// `.result = REJECT` with `.errstr = "BPF_ST imm must be 0 when storing to
/// kptr at off=0"`, `"kptr access size must be BPF_DW"`, `"kptr access
/// cannot have variable offset"` (`F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`),
/// `"R1 doesn't have constant offset. kptr has to be at the constant
/// offset"`, `"kptr access misaligned expected=0 off=7"`
/// (`F_NEEDS_EFFICIENT_UNALIGNED_ACCESS`) and `"variable untrusted_ptr_
/// access var_off=(0x0; 0x7) disallowed"`: the kernel ends the six loads.
const _: () = {
    #[inline(never)]
    fn map_kptr_bpf_st_imm_0(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = ptr::from_mut(r0).cast::<u8>();
        store_kptr_scalar(r0, 0, 1);
        address(r0)
    }

    #[inline(never)]
    fn map_kptr_size_bpf_size_to_bytes_bpf_dw(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = ptr::from_mut(r0).cast::<u8>();
        ended();
        address(r0)
    }

    #[inline(never)]
    fn map_kptr_map_value_non_const_var_off(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = ptr::from_mut(r0).cast::<u8>();
        let r3 = r0;
        let r2 = load_kptr(r0, 0);
        if r2.is_null() {
            return address(r0);
        }
        let r2 = probe32(r2, 0);
        if r2 > 4 {
            return address(r0);
        }
        let _r3 = r3.wrapping_add(offset(r2));
        ended()
    }

    #[inline(never)]
    fn map_kptr_bpf_kptr_xchg_non_const_var_off(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = ptr::from_mut(r0).cast::<u8>();
        let r3 = r0;
        let r2 = load_kptr(r0, 0);
        if r2.is_null() {
            return address(r0);
        }
        let r2 = probe32(r2, 0);
        if r2 > 4 {
            return address(r0);
        }
        let _r1 = r3.wrapping_add(offset(r2));
        let _r2: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn map_kptr_unaligned_boundary_load_store(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = ptr::from_mut(r0).cast::<u8>().wrapping_add(7);
        ended();
        address(r0)
    }

    #[inline(never)]
    fn map_kptr_reject_var_off_0(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = ptr::from_mut(r0).cast::<u8>();
        let r1 = load_kptr(r0, 0);
        if r1.is_null() {
            return address(r0);
        }
        let r2 = probe32(r1, 0);
        if r2 > 4 {
            return address(r0);
        }
        let _r1 = r1.wrapping_add(offset(r2));
        ended();
        address(r0)
    }

    breaks!(
        map_kptr_bpf_st_imm_0,
        map_kptr_size_bpf_size_to_bytes_bpf_dw,
        map_kptr_map_value_non_const_var_off,
        map_kptr_bpf_kptr_xchg_non_const_var_off,
        map_kptr_unaligned_boundary_load_store,
        map_kptr_reject_var_off_0,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/map_kptr.c:156` to `:292`, the untrusted kptr at offset 0 of
/// the value: moved by 4 past its null check and stored back; loaded as 4
/// bytes before its null check; loaded as 8 bytes at its offset 32 past it;
/// its `next` (16) handed to `bpf_this_cpu_ptr` past it; returned as it
/// stands where the check passes; and `bpf_kptr_xchg(r0, 0)` on the field.
/// `.result = REJECT` with `.errstr = "invalid kptr access, R1
/// type=untrusted_ptr_prog_test_ref_kfunc expected=ptr_prog_test"`, `"R0
/// invalid mem access 'untrusted_ptr_or_null_'"`, `"access beyond struct
/// prog_test_ref_kfunc at off 32 size 8"`, `"R1 type=untrusted_ptr_
/// expected=percpu_ptr_"`, `.result = ACCEPT` and `.errstr = "off=0 kptr
/// isn't referenced kptr"`: the kernel loads the fifth program and ends the
/// other five.
const _: () = {
    #[inline(never)]
    fn map_kptr_unref_reject_btf_struct_ids_match_false(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = ptr::from_mut(r0).cast::<u8>();
        let r1 = load_kptr(r0, 0);
        if r1.is_null() {
            return address(r0);
        }
        let _r1 = r1.wrapping_add(4);
        ended();
        address(r0)
    }

    #[inline(never)]
    fn map_kptr_unref_loaded_pointer_marked_as_untrusted(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let _r0 = load_kptr(ptr::from_ref(r0).cast::<u8>(), 0);
        ended()
    }

    #[inline(never)]
    fn map_kptr_unref_correct_in_kernel_type_size(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = load_kptr(ptr::from_ref(r0).cast::<u8>(), 0);
        if r0.is_null() {
            return 0;
        }
        ended()
    }

    #[inline(never)]
    fn map_kptr_unref_inherit_ptr_untrusted_on_struct_walk(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = load_kptr(ptr::from_ref(r0).cast::<u8>(), 0);
        if r0.is_null() {
            return 0;
        }
        let _r1 = probe64(r0, 16);
        ended()
    }

    #[inline(never)]
    fn map_kptr_unref_no_reference_state_created(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = load_kptr(ptr::from_ref(r0).cast::<u8>(), 0);
        if r0.is_null() {
            return address(r0);
        }
        address(r0)
    }

    #[inline(never)]
    fn map_kptr_unref_bpf_kptr_xchg_rejected(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let _r1 = ptr::from_mut(r0).cast::<u8>();
        let _r2: u64 = 0;
        ended();
        0
    }

    pending!(map_kptr_unref_no_reference_state_created => [LinuxSafe, XDP]);
    breaks!(
        map_kptr_unref_reject_btf_struct_ids_match_false,
        map_kptr_unref_loaded_pointer_marked_as_untrusted,
        map_kptr_unref_correct_in_kernel_type_size,
        map_kptr_unref_inherit_ptr_untrusted_on_struct_walk,
        map_kptr_unref_bpf_kptr_xchg_rejected,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/map_kptr.c:293` to `:444`, the referenced kptrs at offsets 8
/// and 16 of the value: the field 8 loaded into `r1` and handed to
/// `bpf_this_cpu_ptr`; `bpf_kptr_xchg(r0 + 8, 0)`, then, past the null
/// check of its answer, that answer moved by 8 swapped into the field 16;
/// the reference `bpf_kfunc_call_test_acquire(r10 - 8)` answers, past its
/// null check, swapped into the field 8, the answer of the swap dropped; the
/// value pointer stored into the field 8 by `BPF_STX`, and 0 by `BPF_ST`;
/// and `bpf_map_delete_elem(map, r0 + 2)`. `.result = REJECT` with
/// `.errstr = "R1 type=rcu_ptr_or_null_ expected=percpu_ptr_"`, `"invalid
/// kptr access, R2 type=ptr_prog_test_ref_kfunc
/// expected=ptr_prog_test_member"`, `"Unreleased reference id=4
/// alloc_insn=20"`, `"store to referenced kptr disallowed"` (twice) and
/// `"kptr cannot be accessed indirectly by helper"`: the kernel ends the
/// six loads.
const _: () = {
    static MAP_KPTR: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 24, 1, 0).value::<BtfPtr>();

    #[inline(never)]
    fn map_kptr_ref_loaded_pointer_marked_as_untrusted(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let _r1 = load_kptr(ptr::from_ref(r0).cast::<u8>(), 8);
        ended()
    }

    #[inline(never)]
    fn map_kptr_ref_reject_off_0(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = ptr::from_mut(r0).cast::<u8>().wrapping_add(8);
        let r7 = r0;
        let r0 = raw::bpf_kptr_xchg(r0, ptr::null_mut());
        if r0.is_null() {
            return 0;
        }
        let _r1 = r7.wrapping_add(8);
        let _r2 = r0.wrapping_add(8);
        ended()
    }

    #[inline(never)]
    fn map_kptr_ref_reference_state_created_and_released_on_xchg(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r7 = ptr::from_mut(r0).cast::<u8>().wrapping_add(8);
        let mut slot: u64 = 0;
        let Some(r0) = bpf_kfunc_call_test_acquire(&raw mut slot) else {
            return 0;
        };
        let _r0 = raw::bpf_kptr_xchg(r7, r0.into_raw().cast());
        0
    }

    #[inline(never)]
    fn map_kptr_ref_reject_stx(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = ptr::from_mut(r0).cast::<u8>();
        let _r1 = r0;
        ended();
        address(r0)
    }

    #[inline(never)]
    fn map_kptr_ref_reject_st(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = ptr::from_mut(r0).cast::<u8>();
        ended();
        address(r0)
    }

    #[inline(never)]
    fn map_kptr_reject_helper_access_to_kptr(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut BtfPtr>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let _r1 = &raw const MAP_KPTR;
        let _r2 = ptr::from_mut(r0).cast::<u8>().wrapping_add(2);
        ended()
    }

    breaks!(
        map_kptr_ref_loaded_pointer_marked_as_untrusted,
        map_kptr_ref_reject_off_0,
        map_kptr_ref_reference_state_created_and_released_on_xchg,
        map_kptr_ref_reject_stx,
        map_kptr_ref_reject_st,
        map_kptr_reject_helper_access_to_kptr,
        => [LinuxSafe, XDP]
    );
};

/// `progs/local_kptr_stash_fail.c:42` to `:83`, the allocated objects a
/// stash takes: past the null check of the lookup of `some_nodes` (the 8
/// bytes of `struct map_value`, the `struct node_data __kptr *node` 0), a
/// new `struct node_data2` (`key[4]`, 32 bytes) whose `key[0]` takes 40,
/// swapped into `node`; and a new `struct node_data` (`key` 0, `data` 8,
/// `node` 16) dropped through its `node` field. `SEC("tc")` with `__failure`
/// and `__msg("invalid kptr access, R2 type=ptr_node_data2
/// expected=ptr_node_data")` and `__msg("R1 must have zero offset when passed
/// to release func")`: the kernel ends both loads.
const _: () = {
    #[inline(never)]
    fn stash_rb_nodes(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        mapval: Option<&mut [u8; 8]>,
        local_type_id: u64,
    ) -> u64 {
        let Some(_mapval) = mapval else {
            return 1;
        };
        let Some(res) = bpf_obj_new(local_type_id) else {
            return 1;
        };
        store64(res.as_ptr().cast_mut(), 0, 40);
        ended();
        0
    }

    #[inline(never)]
    fn drop_rb_node_off(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        mapval: Option<&mut [u8; 8]>,
        local_type_id: u64,
    ) -> u64 {
        let Some(_mapval) = mapval else {
            return 1;
        };
        let res = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if res.is_null() {
            return 1;
        }
        bpf_obj_drop(Referenced::from_raw(res.wrapping_add(16).cast()));
        0
    }

    breaks!(stash_rb_nodes, drop_rb_node_off, => [LinuxSafe, XDP]);
};

/// `progs/percpu_alloc_fail.c:52` to `:152`, the per-CPU objects of
/// `struct val_t` (`b` 0, `c` 8, `d` 16) and the `__percpu_kptr` field `pc`
/// (8) of the 16 bytes of `struct elem` (`sum` 0): past the null check of the
/// lookup of `array` and of `bpf_percpu_obj_new`, the new object swapped into
/// `pc` and the answer dropped, then the global `long ret` stored into `pc`;
/// a new `struct val2_t` (`b` 0) swapped into `pc`; a new object swapped into
/// `pc`, the answer dropped, then `bpf_this_cpu_ptr` of the swapped object,
/// whose `b` lands in `ret`; a per-CPU object handed to `bpf_obj_drop`, and a
/// plain one to `bpf_percpu_obj_drop`. `SEC("?fentry/bpf_fentry_test1")` and
/// `SEC("?fentry.s/bpf_fentry_test1")` with `__failure` and `__msg("store to
/// referenced kptr disallowed")`, `__msg("invalid kptr access, R2
/// type=percpu_ptr_val2_t expected=ptr_val_t")`, `__msg("R1 type=scalar
/// expected=percpu_ptr_, percpu_rcu_ptr_, percpu_trusted_ptr_")`, `__msg("R1
/// expected for bpf_percpu_obj_drop()")` and `__msg("R1 expected for
/// bpf_obj_drop()")`: the kernel ends the five loads.
const _: () = {
    /// `struct val_t` (`progs/percpu_alloc_fail.c`, 24 bytes): `b` 0, `c` 8,
    /// `d` 16.
    #[repr(C)]
    struct ValT {
        b: i64,
        c: i64,
        d: i64,
    }

    /// `struct elem` (`progs/percpu_alloc_fail.c`, 16 bytes): `sum` 0 and
    /// the per-CPU kptr `pc` 8, the value BTF of `array`.
    #[repr(C)]
    struct Elem {
        sum: i64,
        pc: PercpuKptr<ValT>,
    }

    #[inline(never)]
    fn test_array_map_1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        e: Option<&mut Elem>,
        local_type_id: u64,
        ret: &i64,
    ) -> u64 {
        let Some(e) = e else {
            return 0;
        };
        let Some(p) = bpf_percpu_obj_new(local_type_id) else {
            return 0;
        };
        let p = bpf_kptr_xchg(&raw mut e.pc, Some(p.cast()));
        if let Some(p) = p {
            bpf_percpu_obj_drop(p.cast());
        }
        let _ret = *ret;
        ended();
        0
    }

    #[inline(never)]
    fn test_array_map_2(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        e: Option<&mut Elem>,
        local_type_id: u64,
    ) -> u64 {
        let Some(_e) = e else {
            return 0;
        };
        let Some(_p2) = bpf_percpu_obj_new(local_type_id) else {
            return 0;
        };
        ended();
        0
    }

    #[inline(never)]
    fn test_array_map_3(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        e: Option<&mut Elem>,
        local_type_id: u64,
        ret: &mut i64,
    ) -> u64 {
        sleepable();
        let Some(e) = e else {
            return 0;
        };
        let p = bpf_percpu_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if p.is_null() {
            return 0;
        }
        let p1 = raw::bpf_kptr_xchg((&raw mut e.pc).cast(), p);
        if !p1.is_null() {
            bpf_percpu_obj_drop(Referenced::from_raw(p1.cast()));
        }
        let v = bpf_this_cpu_ptr(p);
        *ret = load64(v, 0).cast_signed();
        0
    }

    #[inline(never)]
    fn test_array_map_4(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        local_type_id: u64,
    ) -> u64 {
        sleepable();
        let Some(_p) = bpf_percpu_obj_new(local_type_id) else {
            return 0;
        };
        ended();
        0
    }

    #[inline(never)]
    fn test_array_map_5(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        local_type_id: u64,
    ) -> u64 {
        sleepable();
        let Some(_p) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        ended();
        0
    }

    breaks!(
        test_array_map_1,
        test_array_map_2,
        test_array_map_3,
        test_array_map_4,
        test_array_map_5,
        => [LinuxSafe, XDP]
    );
};

/// `progs/percpu_alloc_fail.c:154` to `:239`, the types a per-CPU kptr
/// takes: past the null check of the lookup of `kernel_percpu_array` (the
/// `struct task_struct __percpu_kptr *task` 0 of 8 bytes) and of
/// `bpf_task_from_pid(1)`, the task swapped into `task`; past the null check
/// of the lookup of `array`, a plain `struct val_t` swapped into `pc` (8);
/// and `bpf_percpu_obj_new` of `struct val_with_ptr_t` (a `char *`), of
/// `struct val_with_rb_root_t` (a `struct bpf_spin_lock`) and of `struct
/// val_600b_t` (600 bytes). `SEC("?syscall")` and
/// `SEC("?fentry.s/bpf_fentry_test1")` with `__failure` and
/// `__msg("invalid kptr access, R2 type=trusted_ptr_
/// expected=ptr_task_struct")`, `__msg("invalid kptr access, R2 type=ptr_
/// expected=ptr_val_t")`, `__msg("bpf_percpu_obj_new type ID argument must be
/// of a struct of scalars")`, `__msg("bpf_percpu_obj_new type ID argument
/// must not contain special fields")` and `__msg("bpf_percpu_obj_new type
/// size (600) is greater than 512")`: the kernel ends the five loads.
const _: () = {
    #[inline(never)]
    fn reject_kernel_ptr_into_percpu_kptr(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        e: Option<&mut [u8; 8]>,
    ) -> u64 {
        sleepable();
        let Some(_e) = e else {
            return 0;
        };
        let Some(_p) = bpf_task_from_pid(1) else {
            return 0;
        };
        ended();
        0
    }

    #[inline(never)]
    fn reject_plain_alloc_into_percpu_kptr(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        e: Option<&mut [u8; 16]>,
        local_type_id: u64,
    ) -> u64 {
        sleepable();
        let Some(_e) = e else {
            return 0;
        };
        let Some(_p) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        ended();
        0
    }

    #[inline(never)]
    fn test_array_map_6(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        ended();
        0
    }

    #[inline(never)]
    fn test_array_map_7(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        ended();
        0
    }

    #[inline(never)]
    fn test_array_map_8(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        sleepable();
        ended();
        0
    }

    breaks!(
        reject_kernel_ptr_into_percpu_kptr,
        reject_plain_alloc_into_percpu_kptr,
        test_array_map_6,
        test_array_map_7,
        test_array_map_8,
        => [LinuxSafe, XDP]
    );
};

/// `progs/uptr_failure.c:17` to `:102`, the `__uptr` fields of a task
/// storage (`datamap`, the 24 bytes of `struct value_type`: `udata` 0, `cgrp`
/// 8, `nested.udata` 16; `struct user_data` holds `result` at 8): past the
/// null check of `bpf_task_storage_get(&datamap, bpf_get_current_task_btf(),
/// 0, BPF_LOCAL_STORAGE_GET_F_CREATE)`, `NULL` stored into `udata` and into
/// `nested.udata`, 0 stored into `udata->result` before any null check of
/// `udata`, and `bpf_kptr_xchg(&v->udata, NULL)`; and a new `struct value_type`
/// whose `udata`, a scalar in an allocated object, is checked and stored
/// through. `SEC("?syscall")` with `__failure` and `__msg("store
/// to uptr disallowed")` (twice), `__msg("R1 invalid mem access
/// 'mem_or_null'")`, `__msg("doesn't point to kptr")` and `__msg("invalid mem
/// access 'scalar'")`: the kernel ends the five loads.
const _: () = {
    static DATAMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 24, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn uptr_write(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let datamap = &raw const DATAMAP;
        let task = bpf_get_current_task_btf();
        let v = bpf_task_storage_get(datamap, task, ptr::null_mut(), 1);
        if v.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn uptr_write_nested(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let datamap = &raw const DATAMAP;
        let task = bpf_get_current_task_btf();
        let v = bpf_task_storage_get(datamap, task, ptr::null_mut(), 1);
        if v.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn uptr_no_null_check(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let datamap = &raw const DATAMAP;
        let task = bpf_get_current_task_btf();
        let v = bpf_task_storage_get(datamap, task, ptr::null_mut(), 1);
        if v.is_null() {
            return 0;
        }
        let udata = load_kptr(v, 0);
        store32(udata, 8, 0);
        0
    }

    #[inline(never)]
    fn uptr_kptr_xchg(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let datamap = &raw const DATAMAP;
        let task = bpf_get_current_task_btf();
        let v = bpf_task_storage_get(datamap, task, ptr::null_mut(), 1);
        if v.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn uptr_obj_new(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        local_type_id: u64,
    ) -> u64 {
        sleepable();
        let Some(v) = bpf_obj_new(local_type_id) else {
            return 0;
        };
        if load64(v.as_ptr(), 0) != 0 {
            ended();
        }
        bpf_obj_drop(v);
        0
    }

    breaks!(
        uptr_write,
        uptr_write_nested,
        uptr_no_null_check,
        uptr_kptr_xchg,
        uptr_obj_new,
        => [LinuxSafe, XDP]
    );
};

/// `less` of `progs/refcounted_kptr.c:67` and of
/// `progs/refcounted_kptr_fail.c:67`: the `key` (0) of the `struct
/// node_data` or `struct node_acquire` each `struct bpf_rb_node` field (16)
/// sits in, compared as `long`.
#[inline(never)]
extern "C" fn less(node_a: *mut u8, node_b: *const u8) -> bool {
    let a = node_a.wrapping_sub(16);
    let b = node_b.wrapping_sub(16);
    load64(a, 0).cast_signed() < load64(b, 0).cast_signed()
}

/// `less_a` of `progs/refcounted_kptr.c:78`: the `key` (0) of the `struct
/// node_acquire` each `node` field (16) sits in, compared as `long`.
#[inline(never)]
extern "C" fn less_a(a: *mut u8, b: *const u8) -> bool {
    let node_a = a.wrapping_sub(16);
    let node_b = b.wrapping_sub(16);
    load64(node_a, 0).cast_signed() < load64(node_b, 0).cast_signed()
}

/// `progs/refcounted_kptr_fail.c:78` to `:126`, the references
/// `bpf_refcount_acquire` takes and answers on a `struct node_acquire`
/// (`key` 0, `data` 8, `node` 16, `refcount` 48): a new object added to
/// `groot` under `glock`, refcounted inside the region, and the answer
/// written past its null check and kept at `exit`; a new object refcounted
/// before its null check, both dropped past their null checks; and the
/// context handed to `bpf_refcount_acquire`. `SEC("?tc")` with `__failure`
/// and `__msg("Unreleased reference id=4 alloc_insn={{[0-9]+}}")`,
/// `__msg("Possibly NULL pointer passed to trusted R1")
/// __msg("requires a non-NULL value of type (void *)")` and `__msg("R1 is
/// neither owning or non-owning ref") __msg("expects a pointer to a
/// BPF-managed refcounted object, but R1 is a context pointer")`: the kernel
/// ends the three loads.
const _: () = {
    #[inline(never)]
    fn rbtree_refcounted_node_ref_escapes(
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
        let m = bpf_refcount_acquire(n)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        bpf_spin_unlock(glock.as_mut_ptr());
        if m.is_null() {
            return 2;
        }
        store64(m, 0, 2);
        0
    }

    #[inline(never)]
    fn refcount_acquire_maybe_null(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        let m = bpf_refcount_acquire(n)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if !m.is_null() {
            bpf_obj_drop(Referenced::from_raw(m.cast()));
        }
        if !n.is_null() {
            bpf_obj_drop(Referenced::from_raw(n.cast()));
        }
        0
    }

    #[inline(never)]
    fn refcount_acquire_non_object(
        context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let _r1 = context;
        u64::from(ended() != 0)
    }

    breaks!(
        rbtree_refcounted_node_ref_escapes,
        refcount_acquire_maybe_null,
        refcount_acquire_non_object,
        => [LinuxSafe, XDP]
    );
};

/// `progs/refcounted_kptr_fail.c:128` to `:240`, the kptrs of
/// `stashed_refcount_only` (the `struct node_refcount_only __kptr *node` 0;
/// `key` 0, `refcount` 8) and of `stashed_rcu_graph` (the `struct
/// rcu_graph_node __kptr *node` 0; `node` 0, `data` 32) in `syscall`
/// programs: past a new `struct node_refcount_only` dropped at once, the
/// lookup and its null check, `node` loaded inside `bpf_rcu_read_lock` past
/// its null check, refcounted, and the answer dropped outside the region before
/// its null check; `node` loaded inside the region, the region closed,
/// then `bpf_rbtree_remove(&graph_root, &node->node)` under `graph_lock`
/// and the answer dropped past its null check; the same load, the region
/// closed, then `bpf_refcount_acquire(node)` dropped past its null check;
/// and `node` loaded under `graph_lock` past its null check, the lock
/// released, then its `data` returned. `SEC("?syscall")` with `__failure`
/// and `__msg("Possibly NULL pointer passed to trusted R1")`,
/// `__msg("bpf_rbtree_remove can only take non-owning or refcounted
/// bpf_rb_node pointer")`, `__msg("R1 is neither owning or non-owning ref")`
/// and `__msg("invalid mem access 'scalar'")`: the kernel ends the four
/// loads.
const _: () = {
    #[inline(never)]
    fn refcount_acquire_rcu_map_kptr_unchecked_drop(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        local_type_id: u64,
        mapval: Option<&mut [u8; 8]>,
    ) -> u64 {
        sleepable();
        let Some(tmp) = bpf_obj_new(local_type_id) else {
            return 3;
        };
        bpf_obj_drop(tmp);
        let Some(mapval) = mapval else {
            return 1;
        };
        bpf_rcu_read_lock();
        let n = load_kptr(mapval.as_ptr(), 0);
        if n.is_null() {
            bpf_rcu_read_unlock();
            return 2;
        }
        let m = bpf_refcount_acquire(n)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        bpf_rcu_read_unlock();
        bpf_obj_drop(Referenced::from_raw(m.cast()));
        0
    }

    #[inline(never)]
    fn rbtree_remove_after_rcu_unlock(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        mapval: Option<&mut [u8; 8]>,
        graph_lock: &mut [u8; 4],
        graph_root: &mut [u8; 16],
    ) -> u64 {
        sleepable();
        let Some(mapval) = mapval else {
            return 0;
        };
        bpf_rcu_read_lock();
        let node = load_kptr(mapval.as_ptr(), 0);
        if node.is_null() {
            bpf_rcu_read_unlock();
            return 0;
        }
        bpf_rcu_read_unlock();
        bpf_spin_lock(graph_lock.as_mut_ptr());
        let rb_node = raw::bpf_rbtree_remove(graph_root.as_mut_ptr(), node)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        bpf_spin_unlock(graph_lock.as_mut_ptr());
        if !rb_node.is_null() {
            bpf_obj_drop(Referenced::from_raw(rb_node.cast()));
        }
        0
    }

    #[inline(never)]
    fn refcount_acquire_after_rcu_unlock(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        mapval: Option<&mut [u8; 8]>,
    ) -> u64 {
        sleepable();
        let Some(mapval) = mapval else {
            return 0;
        };
        bpf_rcu_read_lock();
        let node = load_kptr(mapval.as_ptr(), 0);
        if node.is_null() {
            bpf_rcu_read_unlock();
            return 0;
        }
        bpf_rcu_read_unlock();
        if let Some(r#ref) = bpf_refcount_acquire(node) {
            bpf_obj_drop(r#ref);
        }
        0
    }

    #[inline(never)]
    fn graph_kptr_after_spin_unlock(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        mapval: Option<&mut [u8; 8]>,
        graph_lock: &mut [u8; 4],
    ) -> u64 {
        sleepable();
        let Some(mapval) = mapval else {
            return 0;
        };
        bpf_spin_lock(graph_lock.as_mut_ptr());
        let node = load_kptr(mapval.as_ptr(), 0);
        if node.is_null() {
            bpf_spin_unlock(graph_lock.as_mut_ptr());
            return 0;
        }
        bpf_spin_unlock(graph_lock.as_mut_ptr());
        load64(node, 32)
    }

    breaks!(
        refcount_acquire_rcu_map_kptr_unchecked_drop,
        rbtree_remove_after_rcu_unlock,
        refcount_acquire_after_rcu_unlock,
        graph_kptr_after_spin_unlock,
        => [LinuxSafe, XDP]
    );
};

/// `progs/refcounted_kptr_fail.c:242` to `:312`, owning references kept
/// across a region: a new `struct node_acquire` refcounted outside the
/// region, the answer written and kept at `exit` while the object goes into
/// `groot`; a new `struct node_refcounted` (`key` 0, `list` 8, `refcount`
/// 32) pushed into `head` and popped back under `lock`, then
/// `bpf_refcount_acquire` of the popped `list` node and the drop of its
/// object; and, in a sleepable `fentry.s` program, `bpf_spin_lock(&glock)`
/// and the add into `groot` inside one RCU region and `bpf_spin_unlock`
/// inside the next. `SEC("?tc")` and `SEC("?fentry.s/" SYS_PREFIX
/// "sys_getpgid")` with `__failure` and `__msg("Unreleased reference id=3
/// alloc_insn={{[0-9]+}}")`, `__msg("dereference of modified ptr_ ptr R1")`
/// and `__msg("function calls are not allowed while holding a lock")`: the
/// kernel ends the three loads.
const _: () = {
    #[inline(never)]
    fn rbtree_refcounted_node_ref_escapes_owning_input(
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
        let m = bpf_refcount_acquire(n)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        store64(m, 0, 2);
        bpf_spin_lock(glock.as_mut_ptr());
        raw::bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn refcount_acquire_list_node_offset(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        lock: &mut [u8; 4],
        head: &mut [u8; 16],
    ) -> u64 {
        let node = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if node.is_null() {
            return 1;
        }
        bpf_spin_lock(lock.as_mut_ptr());
        raw::bpf_list_push_front(head.as_mut_ptr(), node.wrapping_add(8));
        let list_node = raw::bpf_list_pop_front(head.as_mut_ptr())
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        bpf_spin_unlock(lock.as_mut_ptr());
        if list_node.is_null() {
            return 2;
        }
        let base = list_node.wrapping_sub(8);
        let r#ref = bpf_refcount_acquire(list_node)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if !r#ref.is_null() {
            bpf_obj_drop(Referenced::from_raw(r#ref.cast()));
        }
        bpf_obj_drop(Referenced::from_raw(base.cast()));
        0
    }

    #[inline(never)]
    fn rbtree_fail_sleepable_lock_across_rcu(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        sleepable();
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 0;
        }
        bpf_rcu_read_lock();
        bpf_spin_lock(glock.as_mut_ptr());
        raw::bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
        bpf_rcu_read_unlock();
        bpf_rcu_read_lock();
        bpf_spin_unlock(glock.as_mut_ptr());
        bpf_rcu_read_unlock();
        0
    }

    breaks!(
        rbtree_refcounted_node_ref_escapes_owning_input,
        refcount_acquire_list_node_offset,
        rbtree_fail_sleepable_lock_across_rcu,
        => [LinuxSafe, XDP]
    );
};

/// `struct node_data` (`progs/refcounted_kptr.c:15`, 80 bytes): `key` 0,
/// `list_data` 8, the tree node `r` 16, the list node `l` 48 and `ref` 72,
/// the object the roots, heads and kptrs of the helpers below hold.
#[repr(C)]
struct NodeData {
    key: i64,
    list_data: i64,
    r: BpfRbNode,
    l: BpfListNode,
    r#ref: BpfRefcount,
}

/// `struct map_value` (`progs/refcounted_kptr.c:22`, 8 bytes): the kptr
/// `node` at 0.
#[repr(C)]
struct MapValue {
    node: Kptr<NodeData>,
}

/// `stashed_nodes` (`progs/refcounted_kptr.c:35` to `:40`): the array map of
/// 2 `struct map_value`, the map the `ld_imm64` of each stash helper below
/// names (`bpf_map_lookup_elem(&stashed_nodes, &idx)`).
static STASHED_NODES: BpfMap =
    BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 2, 0).value::<MapValue>();

/// `__insert_in_tree_and_list` of `progs/refcounted_kptr.c:89`: a new
/// `struct node_data` (`key` 0, `list_data` 8, `r` 16, `l` 48, `ref` 72)
/// refcounted, its second reference written (`key` 123, `list_data` 456),
/// the first added to `root` and the second pushed into `head` under `lock`;
/// -1, -2 or -3 where a step fails, 0 past both. The program writes the
/// second reference past `bpf_refcount_acquire` before any null check, so
/// that reference keeps the raw form.
#[inline(always)]
fn insert_in_tree_and_list(
    head: *mut BpfListHead<NodeData, { core::mem::offset_of!(NodeData, l) }>,
    root: *mut BpfRbRoot<NodeData, { core::mem::offset_of!(NodeData, r) }>,
    lock: *mut u8,
    local_type_id: u64,
) -> i64 {
    let Some(n) = bpf_obj_new(local_type_id) else {
        return -1;
    };
    let n = n.cast::<NodeData>();
    let m = bpf_refcount_acquire(n.as_ptr().cast_mut().cast())
        .map_or(ptr::null_mut(), Referenced::into_raw)
        .cast::<u8>();
    store64(m, 0, 123);
    store64(m, 8, 456);
    bpf_spin_lock(lock);
    if low32(bpf_rbtree_add(root, n, less)).cast_signed() != 0 {
        bpf_spin_unlock(lock);
        bpf_obj_drop(Referenced::from_raw(m.cast()));
        return -2;
    }
    bpf_spin_unlock(lock);
    bpf_spin_lock(lock);
    if low32(raw::bpf_list_push_front(head.cast(), m.wrapping_add(48)))
        .cast_signed()
        != 0
    {
        bpf_spin_unlock(lock);
        return -3;
    }
    bpf_spin_unlock(lock);
    0
}

/// `__stash_map_insert_tree` of `progs/refcounted_kptr.c:122`: a new
/// `struct node_data` whose `key` takes `val`, refcounted, the first
/// reference swapped into `node` of the slot `idx` of `stashed_nodes` and
/// the second added to `root` under `lock`; -1 to -4 where a step fails. The
/// second reference keeps the raw form, the program handing it on before any
/// null check.
#[inline(always)]
fn stash_map_insert_tree(
    idx: i32,
    val: i32,
    root: *mut BpfRbRoot<NodeData, { core::mem::offset_of!(NodeData, r) }>,
    lock: *mut u8,
    local_type_id: u64,
) -> i64 {
    let stashed_nodes = &raw const STASHED_NODES;
    let mapval = bpf_map_lookup_elem(stashed_nodes, ptr::from_ref(&idx).cast());
    if mapval.is_null() {
        return -1;
    }
    let Some(n) = bpf_obj_new(local_type_id) else {
        return -2;
    };
    let n = n.cast::<NodeData>();
    store64(
        n.as_ptr().cast_mut().cast(),
        0,
        i64::from(val).cast_unsigned(),
    );
    let m = bpf_refcount_acquire(n.as_ptr().cast_mut().cast())
        .map_or(ptr::null_mut(), Referenced::into_raw)
        .cast::<u8>();
    if let Some(n) = bpf_kptr_xchg(mapval.cast::<Kptr<NodeData>>(), Some(n)) {
        bpf_obj_drop(n.cast());
        bpf_obj_drop(Referenced::from_raw(m.cast()));
        return -3;
    }
    bpf_spin_lock(lock);
    if low32(raw::bpf_rbtree_add(root.cast(), m.wrapping_add(16), less))
        .cast_signed()
        != 0
    {
        bpf_spin_unlock(lock);
        return -4;
    }
    bpf_spin_unlock(lock);
    0
}

/// `__read_from_tree` of `progs/refcounted_kptr.c:156`: the `key` of the
/// first node of `root` under `lock`, the node removed and dropped where
/// `remove_from_tree` stands; -1 or -2 where a step fails. The first node is
/// the non-owning reference `bpf_rbtree_first` answers, which the removal
/// takes and answers owned again.
#[inline(always)]
fn read_from_tree(
    root: *mut BpfRbRoot<NodeData, { core::mem::offset_of!(NodeData, r) }>,
    lock: *mut u8,
    remove_from_tree: bool,
) -> i64 {
    bpf_spin_lock(lock);
    let n = bpf_rbtree_first(root);
    if n.is_null() {
        bpf_spin_unlock(lock);
        return -1;
    }
    let res = load64(n.cast(), 0).cast_signed();
    if !remove_from_tree {
        bpf_spin_unlock(lock);
        return res;
    }
    let n = bpf_rbtree_remove(root, n);
    bpf_spin_unlock(lock);
    let Some(n) = n else {
        return -2;
    };
    bpf_obj_drop(n.cast());
    res
}

/// `__read_from_list` of `progs/refcounted_kptr.c:189`: the `list_data` of
/// the node popped from the front of `head` under `lock`, the node pushed
/// back, or dropped where `remove_from_list` stands; -1 or -2 where a step
/// fails.
#[inline(always)]
fn read_from_list(
    head: *mut BpfListHead<NodeData, { core::mem::offset_of!(NodeData, l) }>,
    lock: *mut u8,
    remove_from_list: bool,
) -> i64 {
    bpf_spin_lock(lock);
    let Some(n) = bpf_list_pop_front(head) else {
        bpf_spin_unlock(lock);
        return -1;
    };
    let res = n.list_data;
    if remove_from_list {
        bpf_spin_unlock(lock);
        bpf_obj_drop(n.cast());
        return res;
    }
    if low32(bpf_list_push_back(head, n)).cast_signed() != 0 {
        bpf_spin_unlock(lock);
        return -2;
    }
    bpf_spin_unlock(lock);
    res
}

/// `__read_from_unstash` of `progs/refcounted_kptr.c:222`: the `key` of the
/// node swapped out of the slot `idx` of `stashed_nodes`, dropped; -1 or -2
/// where a step fails.
#[inline(always)]
fn read_from_unstash(idx: i32) -> i64 {
    let stashed_nodes = &raw const STASHED_NODES;
    let mapval = bpf_map_lookup_elem(stashed_nodes, ptr::from_ref(&idx).cast());
    if mapval.is_null() {
        return -1;
    }
    let Some(n) = bpf_kptr_xchg(mapval.cast::<Kptr<NodeData>>(), None) else {
        return -2;
    };
    let val = n.key;
    bpf_obj_drop(n.cast());
    val
}

/// `__add_in_list` of `progs/refcounted_kptr.c:415`: a new `struct
/// node_data` pushed into the front of `head` under `lock`, and the second
/// reference `bpf_refcount_acquire` answers for it, which the caller takes
/// before any null check (the raw form); null where the allocation fails.
#[inline(always)]
fn add_in_list(
    head: *mut BpfListHead<NodeData, { core::mem::offset_of!(NodeData, l) }>,
    lock: *mut u8,
    local_type_id: u64,
) -> *mut u8 {
    let Some(node_new) = bpf_obj_new(local_type_id) else {
        return ptr::null_mut();
    };
    let node_new = node_new.cast::<NodeData>();
    let node_ref = bpf_refcount_acquire(node_new.as_ptr().cast_mut().cast())
        .map_or(ptr::null_mut(), Referenced::into_raw)
        .cast::<u8>();
    bpf_spin_lock(lock);
    bpf_list_push_front(head, node_new);
    bpf_spin_unlock(lock);
    node_ref
}

/// `progs/refcounted_kptr.c:241` to `:384`, the reads of one node from
/// both graphs and from a stash: `__insert_in_tree_and_list(&head, &root,
/// &lock)`, then `__read_from_tree` and `__read_from_list` (the eight
/// `INSERT_READ_BOTH` programs, the tree read first and then the list read
/// first, each removing from the tree, the list, both or neither), the sum
/// of the two reads returned; the same insert, then `__read_from_tree` or
/// `__read_from_list` twice with removal, the second read failing (the two
/// `INSERT_DOUBLE_READ_AND_DEL` programs); and `__stash_map_insert_tree(0,
/// 42, &root, &lock)`, then `__read_from_tree` and `__read_from_unstash(0)`
/// (the two `INSERT_STASH_READ` programs). `SEC("tc")` with `__success
/// __retval(579)` (eight times), `__success __retval(-1)` (twice) and
/// `__success __retval(84)` (twice): the kernel loads the twelve programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro insert_read_both($(
        $name:ident: $tree_first:literal, $rem_tree:literal, $rem_list:literal;
    )+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
                head: &mut [u8; 16],
                root: &mut [u8; 16],
                lock: &mut [u8; 4],
                local_type_id: u64,
            ) -> u64 {
                let head = head.as_mut_ptr();
                let root = root.as_mut_ptr();
                let lock = lock.as_mut_ptr();
                let err = insert_in_tree_and_list(head.cast(), root.cast(), lock, local_type_id);
                if err != 0 {
                    return err.cast_unsigned();
                }
                let (tree_data, list_data) = if $tree_first {
                    let err = read_from_tree(root.cast(), lock, $rem_tree);
                    if err < 0 {
                        return err.cast_unsigned();
                    }
                    let tree_data = err;
                    let err = read_from_list(head.cast(), lock, $rem_list);
                    if err < 0 {
                        return err.cast_unsigned();
                    }
                    (tree_data, err)
                } else {
                    let err = read_from_list(head.cast(), lock, $rem_list);
                    if err < 0 {
                        return err.cast_unsigned();
                    }
                    let list_data = err;
                    let err = read_from_tree(root.cast(), lock, $rem_tree);
                    if err < 0 {
                        return err.cast_unsigned();
                    }
                    (err, list_data)
                };
                tree_data.wrapping_add(list_data).cast_unsigned()
            }
        )+
    }

    insert_read_both!(
        insert_and_remove_tree_true_list_true: true, true, true;
        insert_and_remove_tree_false_list_false: true, false, false;
        insert_and_remove_tree_true_list_false: true, true, false;
        insert_and_remove_tree_false_list_true: true, false, true;
        insert_and_remove_lf_tree_true_list_true: false, true, true;
        insert_and_remove_lf_tree_false_list_false: false, false, false;
        insert_and_remove_lf_tree_true_list_false: false, true, false;
        insert_and_remove_lf_tree_false_list_true: false, false, true;
    );

    #[allow(non_snake_case)]
    #[inline(never)]
    fn insert_double___read_from_tree_and_del_root(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut [u8; 16],
        root: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let root = root.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let err = insert_in_tree_and_list(
            head.cast(),
            root.cast(),
            lock,
            local_type_id,
        );
        if err != 0 {
            return err.cast_unsigned();
        }
        let err = read_from_tree(root.cast(), lock, true);
        if err < 0 {
            return err.cast_unsigned();
        }
        let list_data = err;
        let err = read_from_tree(root.cast(), lock, true);
        if err < 0 {
            return err.cast_unsigned();
        }
        err.wrapping_add(list_data).cast_unsigned()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn insert_double___read_from_list_and_del_head(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut [u8; 16],
        root: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let root = root.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let err = insert_in_tree_and_list(
            head.cast(),
            root.cast(),
            lock,
            local_type_id,
        );
        if err != 0 {
            return err.cast_unsigned();
        }
        let err = read_from_list(head.cast(), lock, true);
        if err < 0 {
            return err.cast_unsigned();
        }
        let list_data = err;
        let err = read_from_list(head.cast(), lock, true);
        if err < 0 {
            return err.cast_unsigned();
        }
        err.wrapping_add(list_data).cast_unsigned()
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro insert_stash_read($($name:ident: $rem_tree:literal;)+) {
        $(
            #[allow(non_snake_case)]
            #[inline(never)]
            fn $name(
                _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
                root: &mut [u8; 16],
                lock: &mut [u8; 4],
                local_type_id: u64,
            ) -> u64 {
                let root = root.as_mut_ptr();
                let lock = lock.as_mut_ptr();
                let err = stash_map_insert_tree(
                    0,
                    42,
                    root.cast(),
                    lock,
                    local_type_id,
                );
                if err != 0 {
                    return err.cast_unsigned();
                }
                let err = read_from_tree(root.cast(), lock, $rem_tree);
                if err < 0 {
                    return err.cast_unsigned();
                }
                let tree_data = err;
                let err = read_from_unstash(0);
                if err < 0 {
                    return err.cast_unsigned();
                }
                let map_data = err;
                tree_data.wrapping_add(map_data).cast_unsigned()
            }
        )+
    }

    insert_stash_read!(
        insert_rbtree_and_stash__del_tree_true: true;
        insert_rbtree_and_stash__del_tree_false: false;
    );

    pending!(
        insert_and_remove_tree_true_list_true,
        insert_and_remove_tree_false_list_false,
        insert_and_remove_tree_true_list_false,
        insert_and_remove_tree_false_list_true,
        insert_and_remove_lf_tree_true_list_true,
        insert_and_remove_lf_tree_false_list_false,
        insert_and_remove_lf_tree_true_list_false,
        insert_and_remove_lf_tree_false_list_true,
        insert_double___read_from_tree_and_del_root,
        insert_double___read_from_list_and_del_head,
        insert_rbtree_and_stash__del_tree_true,
        insert_rbtree_and_stash__del_tree_false,
        => [LinuxSafe, XDP]
    );
};

/// `progs/refcounted_kptr.c:386` to `:722`, the list kfuncs on `head` under
/// `lock`: `bpf_list_empty` before and after a push; two nodes of
/// `__add_in_list` checked with `bpf_list_is_first` and `bpf_list_is_last`
/// directly, through `bpf_list_front` and `bpf_list_back`, and one node
/// checked as both; two nodes deleted through `bpf_list_del` on their own
/// references; a node of `__insert_in_tree_and_list` removed from `root`,
/// then deleted from `head`; a node deleted through the answer of
/// `bpf_list_front`; and a new node linked by `bpf_list_add` past a node of
/// `__add_in_list` and past the answer of `bpf_list_front`. `SEC("tc")` with
/// `__success __retval(0)` (nine times): the kernel loads the nine
/// programs.
const _: () = {
    /// `struct node_data` (`progs/refcounted_kptr.c`, 80 bytes): `key` 0,
    /// `list_data` 8, `r` 16, `l` 48, `ref` 72.
    #[repr(C)]
    struct NodeData {
        key: i64,
        list_data: i64,
        r: BpfRbNode,
        l: BpfListNode,
        r#ref: BpfRefcount,
    }

    #[inline(never)]
    fn list_empty_test(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        bpf_spin_lock(lock);
        if !(bpf_list_empty(head) != 0) {
            bpf_spin_unlock(lock);
            return i64::from(-1_i32).cast_unsigned();
        }
        bpf_spin_unlock(lock);
        let node_new = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if node_new.is_null() {
            return i64::from(-2_i32).cast_unsigned();
        }
        bpf_spin_lock(lock);
        raw::bpf_list_push_front(head, node_new.wrapping_add(48));
        if bpf_list_empty(head) != 0 {
            bpf_spin_unlock(lock);
            return i64::from(-3_i32).cast_unsigned();
        }
        bpf_spin_unlock(lock);
        0
    }

    #[inline(never)]
    fn list_is_edge_test1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let mut err: i32 = 0;
        let node_last = add_in_list(head.cast(), lock, local_type_id);
        if node_last.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let node_first = add_in_list(head.cast(), lock, local_type_id);
        if node_first.is_null() {
            bpf_obj_drop(Referenced::from_raw(node_last.cast()));
            return i64::from(-2_i32).cast_unsigned();
        }
        bpf_spin_lock(lock);
        'fail: {
            if !(bpf_list_is_first(head, node_first.wrapping_add(48)) != 0) {
                err = -3;
                break 'fail;
            }
            if !(bpf_list_is_last(head, node_last.wrapping_add(48)) != 0) {
                err = -4;
            }
        }
        bpf_spin_unlock(lock);
        bpf_obj_drop(Referenced::from_raw(node_first.cast()));
        bpf_obj_drop(Referenced::from_raw(node_last.cast()));
        i64::from(err).cast_unsigned()
    }

    #[inline(never)]
    fn list_is_edge_test2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let mut err: i64 = 0;
        let a = add_in_list(head.cast(), lock, local_type_id);
        if a.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let b = add_in_list(head.cast(), lock, local_type_id);
        if b.is_null() {
            bpf_obj_drop(Referenced::from_raw(a.cast()));
            return i64::from(-2_i32).cast_unsigned();
        }
        bpf_spin_lock(lock);
        'out_unlock: {
            let front = raw::bpf_list_front(head);
            let back = raw::bpf_list_back(head);
            if front.is_null() || back.is_null() {
                err = -3;
                break 'out_unlock;
            }
            if !(bpf_list_is_first(head, front) != 0)
                || (bpf_list_is_last(head, front) != 0)
            {
                err = -4;
                break 'out_unlock;
            }
            if !(bpf_list_is_last(head, back) != 0)
                || (bpf_list_is_first(head, back) != 0)
            {
                err = -5;
            }
        }
        bpf_spin_unlock(lock);
        bpf_obj_drop(Referenced::from_raw(a.cast()));
        bpf_obj_drop(Referenced::from_raw(b.cast()));
        err.cast_unsigned()
    }

    #[inline(never)]
    fn list_is_edge_test3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let mut err: i64 = 0;
        let tmp = add_in_list(head.cast(), lock, local_type_id);
        if tmp.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        bpf_spin_lock(lock);
        let node = raw::bpf_list_front(head);
        if node.is_null() {
            bpf_spin_unlock(lock);
            bpf_obj_drop(Referenced::from_raw(tmp.cast()));
            return i64::from(-2_i32).cast_unsigned();
        }
        if !(bpf_list_is_first(head, node) != 0)
            || !(bpf_list_is_last(head, node) != 0)
        {
            err = -3;
        }
        bpf_spin_unlock(lock);
        bpf_obj_drop(Referenced::from_raw(tmp.cast()));
        err.cast_unsigned()
    }

    #[inline(never)]
    fn list_del_test1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let mut err: i32 = 0;
        let node_last = add_in_list(head.cast(), lock, local_type_id);
        if node_last.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let node_first = add_in_list(head.cast(), lock, local_type_id);
        if node_first.is_null() {
            bpf_obj_drop(Referenced::from_raw(node_last.cast()));
            return i64::from(-2_i32).cast_unsigned();
        }
        bpf_spin_lock(lock);
        let bpf_node_last = raw::bpf_list_del(head, node_last.wrapping_add(48))
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        let bpf_node_first =
            raw::bpf_list_del(head, node_first.wrapping_add(48))
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>();
        bpf_spin_unlock(lock);
        if bpf_node_first.is_null() {
            err = -3;
        } else {
            bpf_obj_drop(Referenced::from_raw(
                bpf_node_first.wrapping_sub(48).cast(),
            ));
        }
        if bpf_node_last.is_null() {
            err = -4;
        } else {
            bpf_obj_drop(Referenced::from_raw(
                bpf_node_last.wrapping_sub(48).cast(),
            ));
        }
        bpf_obj_drop(Referenced::from_raw(node_first.cast()));
        bpf_obj_drop(Referenced::from_raw(node_last.cast()));
        i64::from(err).cast_unsigned()
    }

    #[inline(never)]
    fn list_del_test2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut [u8; 16],
        root: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let root = root.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let err = insert_in_tree_and_list(
            head.cast(),
            root.cast(),
            lock,
            local_type_id,
        );
        if err != 0 {
            return err.cast_unsigned();
        }
        bpf_spin_lock(lock);
        let rb = raw::bpf_rbtree_first(root);
        if rb.is_null() {
            bpf_spin_unlock(lock);
            return (-4_i64).cast_unsigned();
        }
        let rb = raw::bpf_rbtree_remove(root, rb)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if rb.is_null() {
            bpf_spin_unlock(lock);
            return (-5_i64).cast_unsigned();
        }
        let n = rb.wrapping_sub(16);
        let l = raw::bpf_list_del(head, n.wrapping_add(48))
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        bpf_spin_unlock(lock);
        bpf_obj_drop(Referenced::from_raw(n.cast()));
        if l.is_null() {
            return (-6_i64).cast_unsigned();
        }
        bpf_obj_drop(Referenced::from_raw(l.wrapping_sub(48).cast()));
        0
    }

    #[inline(never)]
    fn list_del_test3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut BpfListHead<
            NodeData,
            { core::mem::offset_of!(NodeData, l) },
        >,
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = ptr::from_mut(head);
        let lock = lock.as_mut_ptr();
        let err: i64;
        let tmp = add_in_list(head.cast(), lock, local_type_id);
        if tmp.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        bpf_spin_lock(lock);
        'fail: {
            let bpf_node = bpf_list_front(head);
            if bpf_node.is_null() {
                bpf_spin_unlock(lock);
                err = -2;
                break 'fail;
            }
            let l = bpf_list_del(head, bpf_node);
            bpf_spin_unlock(lock);
            let Some(l) = l else {
                err = -3;
                break 'fail;
            };
            bpf_obj_drop(l.cast());
            bpf_obj_drop(Referenced::from_raw(tmp.cast()));
            return 0;
        }
        bpf_obj_drop(Referenced::from_raw(tmp.cast()));
        err.cast_unsigned()
    }

    #[inline(never)]
    fn list_add_test1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let mut err: i64;
        let node_first = add_in_list(head.cast(), lock, local_type_id);
        if node_first.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        'fail: {
            let new_node = bpf_obj_new(local_type_id)
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>();
            if new_node.is_null() {
                err = -2;
                break 'fail;
            }
            bpf_spin_lock(lock);
            err = i64::from(
                low32(bpf_list_add(
                    head,
                    new_node.wrapping_add(48),
                    node_first.wrapping_add(48),
                ))
                .cast_signed(),
            );
            bpf_spin_unlock(lock);
            if err != 0 {
                err = -3;
            }
        }
        bpf_obj_drop(Referenced::from_raw(node_first.cast()));
        err.cast_unsigned()
    }

    #[inline(never)]
    fn list_add_test2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let mut err: i64;
        let tmp = add_in_list(head.cast(), lock, local_type_id);
        if tmp.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        'fail: {
            let new_node = bpf_obj_new(local_type_id)
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>();
            if new_node.is_null() {
                err = -2;
                break 'fail;
            }
            bpf_spin_lock(lock);
            let bpf_node = raw::bpf_list_front(head);
            if bpf_node.is_null() {
                bpf_spin_unlock(lock);
                bpf_obj_drop(Referenced::from_raw(new_node.cast()));
                err = -3;
                break 'fail;
            }
            err = i64::from(
                low32(bpf_list_add(head, new_node.wrapping_add(48), bpf_node))
                    .cast_signed(),
            );
            bpf_spin_unlock(lock);
            if err != 0 {
                err = -4;
            }
        }
        bpf_obj_drop(Referenced::from_raw(tmp.cast()));
        err.cast_unsigned()
    }

    pending!(
        list_empty_test,
        list_is_edge_test1,
        list_is_edge_test2,
        list_is_edge_test3,
        list_del_test1,
        list_del_test2,
        list_del_test3,
        list_add_test1,
        list_add_test2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/refcounted_kptr.c:724` to `:805`, the lock a list kfunc takes: a
/// new node pushed to the back of the zero-initialized `head` (8) of a
/// lookup of `uninit_head_map` (the 24 bytes of `struct uninit_head_val`,
/// `lock` 0) under its `lock`, the answer of the push returned; and
/// `bpf_list_del` and `bpf_list_add` on `head` with `lock` left free.
/// `SEC("tc")` with `__success __retval(0)` and `SEC("?tc")` with
/// `__failure __msg("bpf_spin_lock at off=32 must be held for
/// bpf_list_head")` (twice): the kernel loads the first program and ends the
/// other two.
const _: () = {
    #[inline(never)]
    fn list_push_back_uninit_head(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        st: Option<&mut [u8; 24]>,
        local_type_id: u64,
    ) -> u64 {
        let Some(st) = st else {
            return i64::from(-1_i32).cast_unsigned();
        };
        let node = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if node.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let st = st.as_mut_ptr();
        bpf_spin_lock(st);
        let ret = low32(raw::bpf_list_push_back(
            st.wrapping_add(8),
            node.wrapping_add(48),
        ))
        .cast_signed();
        bpf_spin_unlock(st);
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn list_del_without_lock_fail(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut [u8; 16],
        local_type_id: u64,
    ) -> u64 {
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return (-1_i64).cast_unsigned();
        }
        let l = raw::bpf_list_del(head.as_mut_ptr(), n.wrapping_add(48))
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        bpf_obj_drop(Referenced::from_raw(n.cast()));
        if l.is_null() {
            return (-2_i64).cast_unsigned();
        }
        bpf_obj_drop(Referenced::from_raw(l.wrapping_sub(48).cast()));
        0
    }

    #[inline(never)]
    fn list_add_without_lock_fail(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut [u8; 16],
        local_type_id: u64,
    ) -> u64 {
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return (-1_i64).cast_unsigned();
        }
        let prev = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if prev.is_null() {
            bpf_obj_drop(Referenced::from_raw(n.cast()));
            return (-1_i64).cast_unsigned();
        }
        let err = low32(bpf_list_add(
            head.as_mut_ptr(),
            n.wrapping_add(48),
            prev.wrapping_add(48),
        ))
        .cast_signed();
        bpf_obj_drop(Referenced::from_raw(prev.cast()));
        if err != 0 {
            return (-2_i64).cast_unsigned();
        }
        0
    }

    pending!(list_push_back_uninit_head => [LinuxSafe, XDP]);
    breaks!(
        list_del_without_lock_fail,
        list_add_without_lock_fail,
        => [LinuxSafe, XDP]
    );
};

/// `__stash_map_empty_xchg` of `progs/refcounted_kptr.c:896`: the owning
/// `n` swapped into `node` of the slot `idx` of `stashed_nodes`, dropped
/// where the lookup fails (1), and the answer of the swap dropped where the
/// slot held a node (2).
#[inline(always)]
fn stash_map_empty_xchg(n: *mut u8, idx: i32) -> i64 {
    let stashed_nodes = &raw const STASHED_NODES;
    let mapval = bpf_map_lookup_elem(stashed_nodes, ptr::from_ref(&idx).cast());
    if mapval.is_null() {
        bpf_obj_drop(Referenced::from_raw(n.cast()));
        return 1;
    }
    let n = raw::bpf_kptr_xchg(mapval, n);
    if !n.is_null() {
        bpf_obj_drop(Referenced::from_raw(n.cast()));
        return 2;
    }
    0
}

/// `probe_read_refcount` of `progs/refcounted_kptr.c:1055`: the 4 bytes at
/// the address the global `ref` holds, read through
/// `bpf_probe_read_kernel`.
#[inline(always)]
fn probe_read_refcount(r#ref: &u64) -> i32 {
    let mut refcount = 0_u32;
    bpf_probe_read_kernel(
        ptr::from_mut(&mut refcount).cast(),
        4,
        ptr::with_exposed_provenance(offset(*r#ref)),
    );
    refcount.cast_signed()
}

/// `__insert_in_list` of `progs/refcounted_kptr.c:1063`: a new `struct
/// node_data` refcounted, the first reference swapped into the kptr field
/// `node` addresses and the second pushed into `head` under `lock`, the
/// address of its `ref` (72) kept in the global `ref`; the refcount
/// `probe_read_refcount` reads, or -1 or -2 where a step fails.
#[inline(always)]
fn insert_in_list(
    head: *mut u8,
    lock: *mut u8,
    node: *mut u8,
    local_type_id: u64,
    r#ref: &mut u64,
) -> i32 {
    let node_new = bpf_obj_new(local_type_id)
        .map_or(ptr::null_mut(), Referenced::into_raw)
        .cast::<u8>();
    if node_new.is_null() {
        return -1;
    }
    let node_ref = bpf_refcount_acquire(node_new)
        .map_or(ptr::null_mut(), Referenced::into_raw)
        .cast::<u8>();
    let node_old = raw::bpf_kptr_xchg(node, node_new);
    if !node_old.is_null() {
        bpf_obj_drop(Referenced::from_raw(node_old.cast()));
        bpf_obj_drop(Referenced::from_raw(node_ref.cast()));
        return -2;
    }
    bpf_spin_lock(lock);
    raw::bpf_list_push_front(head, node_ref.wrapping_add(48));
    *r#ref = address(node_ref.wrapping_add(72));
    bpf_spin_unlock(lock);
    probe_read_refcount(r#ref)
}

/// `progs/refcounted_kptr.c:807` to `:1129`, owning references of a
/// refcounted node: `bpf_refcount_acquire` inside and before the region
/// that adds the node into `aroot`, the answer written and dropped; an owning
/// `struct node_refcount_only` (`key` 0, `refcount` 8) refcounted with no
/// null check, both dropped; the kptr of `stashed_refcount_only` refcounted
/// inside an RCU region past both null checks; the three
/// `rbtree_wrong_owner_remove_fail` programs, which stash two references of
/// one node into the slots 0 and 1 of `stashed_nodes`, add the node of slot
/// 0 into `broot` under `block`, and push the node of slot 1 into `head` and
/// remove it from `root` under `lock`; the add, `bpf_rbtree_first` and
/// `bpf_rbtree_remove` of a sleepable program inside an explicit RCU region and
/// inside the region the sleepable program holds by itself; and the
/// `percpu_hash` programs, which stash a node into the per-CPU value of key 0
/// and read its refcount through `bpf_probe_read_kernel`. `SEC("tc")`,
/// `SEC("?syscall")`, `SEC("syscall")` and `SEC("?fentry.s/" SYS_PREFIX
/// "sys_getpgid")` with `__success` (six times) and the success the loader
/// takes by default (six times): the kernel loads the twelve programs.
const _: () = {
    /// `struct node_data` (`progs/refcounted_kptr.c`, 80 bytes): `key` 0,
    /// `list_data` 8, `r` 16, `l` 48, `ref` 72.
    #[repr(C)]
    struct NodeData {
        key: i64,
        list_data: i64,
        r: BpfRbNode,
        l: BpfListNode,
        r#ref: BpfRefcount,
    }

    /// `struct map_value` (`progs/refcounted_kptr.c`, 8 bytes): `node` 0.
    #[repr(C)]
    struct MapValue {
        node: Kptr<NodeData>,
    }

    static PERCPU_HASH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_HASH, 4, 8, 1, 0).value::<MapValue>();

    #[inline(never)]
    fn rbtree_refcounted_node_ref_escapes(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        alock: &mut [u8; 4],
        aroot: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 1;
        }
        bpf_spin_lock(alock.as_mut_ptr());
        raw::bpf_rbtree_add(aroot.as_mut_ptr(), n.wrapping_add(16), less_a);
        let m = bpf_refcount_acquire(n)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        bpf_spin_unlock(alock.as_mut_ptr());
        if m.is_null() {
            return 2;
        }
        store64(m, 0, 2);
        bpf_obj_drop(Referenced::from_raw(m.cast()));
        0
    }

    #[inline(never)]
    fn rbtree_refcounted_node_ref_escapes_owning_input(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
        alock: &mut [u8; 4],
        aroot: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 1;
        }
        let m = bpf_refcount_acquire(n)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        store64(m, 0, 2);
        bpf_spin_lock(alock.as_mut_ptr());
        raw::bpf_rbtree_add(aroot.as_mut_ptr(), n.wrapping_add(16), less_a);
        bpf_spin_unlock(alock.as_mut_ptr());
        bpf_obj_drop(Referenced::from_raw(m.cast()));
        0
    }

    #[inline(never)]
    fn refcount_acquire_owning_input_no_null_check(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let Some(n) = bpf_obj_new(local_type_id) else {
            return 1;
        };
        let m = bpf_refcount_acquire(n.as_ptr().cast_mut())
            .map_or(ptr::null_mut(), Referenced::into_raw);
        bpf_obj_drop(Referenced::from_raw(m));
        bpf_obj_drop(n);
        0
    }

    #[inline(never)]
    fn refcount_acquire_rcu_map_kptr_null_checked(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        mapval: Option<&mut [u8; 8]>,
    ) -> u64 {
        sleepable();
        let Some(mapval) = mapval else {
            return 1;
        };
        bpf_rcu_read_lock();
        let n = load_kptr(mapval.as_ptr(), 0);
        if n.is_null() {
            bpf_rcu_read_unlock();
            return 2;
        }
        let m = bpf_refcount_acquire(n);
        bpf_rcu_read_unlock();
        let Some(m) = m else {
            return 3;
        };
        bpf_obj_drop(m);
        0
    }

    #[inline(never)]
    fn rbtree_wrong_owner_remove_fail_a1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        local_type_id: u64,
    ) -> u64 {
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 1;
        }
        let m = bpf_refcount_acquire(n)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if stash_map_empty_xchg(n, 0) != 0 {
            bpf_obj_drop(Referenced::from_raw(m.cast()));
            return 2;
        }
        if stash_map_empty_xchg(m, 1) != 0 {
            return 3;
        }
        0
    }

    #[inline(never)]
    fn rbtree_wrong_owner_remove_fail_b(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        mapval: Option<&mut [u8; 8]>,
        block: &mut [u8; 4],
        broot: &mut [u8; 16],
    ) -> u64 {
        let Some(mapval) = mapval else {
            return 1;
        };
        let n = raw::bpf_kptr_xchg(mapval.as_mut_ptr(), ptr::null_mut());
        if n.is_null() {
            return 2;
        }
        bpf_spin_lock(block.as_mut_ptr());
        raw::bpf_rbtree_add(broot.as_mut_ptr(), n.wrapping_add(16), less);
        bpf_spin_unlock(block.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn rbtree_wrong_owner_remove_fail_a2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        mapval: Option<&mut [u8; 8]>,
        lock: &mut [u8; 4],
        root: &mut [u8; 16],
        head: &mut [u8; 16],
    ) -> u64 {
        let Some(mapval) = mapval else {
            return 1;
        };
        let m = raw::bpf_kptr_xchg(mapval.as_mut_ptr(), ptr::null_mut());
        if m.is_null() {
            return 2;
        }
        bpf_spin_lock(lock.as_mut_ptr());
        raw::bpf_list_push_back(head.as_mut_ptr(), m.wrapping_add(48));
        let res = raw::bpf_rbtree_remove(root.as_mut_ptr(), m.wrapping_add(16))
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        bpf_spin_unlock(lock.as_mut_ptr());
        if !res.is_null() {
            bpf_obj_drop(Referenced::from_raw(res.wrapping_sub(16).cast()));
            return 3;
        }
        0
    }

    #[inline(never)]
    fn rbtree_sleepable_rcu(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        local_type_id: u64,
        lock: &mut [u8; 4],
        root: &mut [u8; 16],
    ) -> u64 {
        sleepable();
        let mut m = ptr::null_mut();
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 0;
        }
        let root = root.as_mut_ptr();
        bpf_rcu_read_lock();
        bpf_spin_lock(lock.as_mut_ptr());
        raw::bpf_rbtree_add(root, n.wrapping_add(16), less);
        'err_out: {
            let rb = raw::bpf_rbtree_first(root);
            if rb.is_null() {
                break 'err_out;
            }
            let rb = raw::bpf_rbtree_remove(root, rb)
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>();
            if rb.is_null() {
                break 'err_out;
            }
            m = rb.wrapping_sub(16);
        }
        bpf_spin_unlock(lock.as_mut_ptr());
        bpf_rcu_read_unlock();
        if !m.is_null() {
            bpf_obj_drop(Referenced::from_raw(m.cast()));
        }
        0
    }

    #[inline(never)]
    fn rbtree_sleepable_rcu_no_explicit_rcu_lock(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        local_type_id: u64,
        lock: &mut [u8; 4],
        root: &mut [u8; 16],
    ) -> u64 {
        sleepable();
        let mut m = ptr::null_mut();
        let n = bpf_obj_new(local_type_id)
            .map_or(ptr::null_mut(), Referenced::into_raw)
            .cast::<u8>();
        if n.is_null() {
            return 0;
        }
        let root = root.as_mut_ptr();
        bpf_spin_lock(lock.as_mut_ptr());
        raw::bpf_rbtree_add(root, n.wrapping_add(16), less);
        'err_out: {
            let rb = raw::bpf_rbtree_first(root);
            if rb.is_null() {
                break 'err_out;
            }
            let rb = raw::bpf_rbtree_remove(root, rb)
                .map_or(ptr::null_mut(), Referenced::into_raw)
                .cast::<u8>();
            if rb.is_null() {
                break 'err_out;
            }
            m = rb.wrapping_sub(16);
        }
        bpf_spin_unlock(lock.as_mut_ptr());
        if !m.is_null() {
            bpf_obj_drop(Referenced::from_raw(m.cast()));
        }
        0
    }

    #[inline(never)]
    fn percpu_hash_refcount_leak(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
        r#ref: &mut u64,
    ) -> u64 {
        let percpu_hash = &raw const PERCPU_HASH;
        let key: i32 = 0;
        let v = bpf_map_lookup_percpu_elem(
            percpu_hash,
            ptr::from_ref(&key).cast(),
            0,
        );
        if v.is_null() {
            return 0;
        }
        let ret = insert_in_list(
            head.as_mut_ptr(),
            lock.as_mut_ptr(),
            v,
            local_type_id,
            r#ref,
        );
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn clear_percpu_hash_kptr(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        r#ref: &u64,
    ) -> u64 {
        sleepable();
        let percpu_hash = &raw const PERCPU_HASH;
        let key: i32 = 0;
        let v = bpf_map_lookup_percpu_elem(
            percpu_hash,
            ptr::from_ref(&key).cast(),
            0,
        );
        if v.is_null() {
            return 0;
        }
        let n = raw::bpf_kptr_xchg(v, ptr::null_mut());
        if n.is_null() {
            return 0;
        }
        bpf_obj_drop(Referenced::from_raw(n.cast()));
        i64::from(probe_read_refcount(r#ref)).cast_unsigned()
    }

    #[inline(never)]
    fn check_percpu_hash_refcount(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        r#ref: &u64,
    ) -> u64 {
        i64::from(probe_read_refcount(r#ref)).cast_unsigned()
    }

    holds!(check_percpu_hash_refcount => [LinuxSafe, XDP]);
    pending!(
        rbtree_refcounted_node_ref_escapes,
        rbtree_refcounted_node_ref_escapes_owning_input,
        refcount_acquire_owning_input_no_null_check,
        refcount_acquire_rcu_map_kptr_null_checked,
        rbtree_wrong_owner_remove_fail_a1,
        rbtree_wrong_owner_remove_fail_b,
        rbtree_wrong_owner_remove_fail_a2,
        rbtree_sleepable_rcu,
        rbtree_sleepable_rcu_no_explicit_rcu_lock,
        percpu_hash_refcount_leak,
        clear_percpu_hash_kptr,
        => [LinuxSafe, XDP]
    );
};

/// `progs/map_kptr.c:136` to `:651`, the programs `map_kptr__open_and_load`
/// loads together over the 16-byte `struct map_value` (`unref_ptr` 0, a
/// `__kptr_untrusted` field, and `ref_ptr` 8, a `__kptr` field) of its
/// array, hash, LRU, per-CPU, local storage and map-in-map maps, and the
/// `.data` global `ref` (1). The `static` `test_kptr` stores the loaded
/// `unref_ptr` back, checks `a + b` of it (`a` 0 and `b` 4 of `struct
/// prog_test_ref_kfunc`, probe loads), and walks `ref_ptr` through
/// `bpf_kfunc_call_test_ref`, `bpf_kptr_xchg` and
/// `bpf_kfunc_call_test_acquire`, storing each pointer into `unref_ptr`; the
/// `__always_inline` `test_map_kptr_ref_pre` and `test_map_kptr_ref_post`
/// exchange an acquired object into `ref_ptr` and out of it, comparing
/// `cnt` (24) of `p->next` (16) with `ref`; `read_ref_count`,
/// `stash_ref_ptr` and `check_refs` count and stash references for the
/// `syscall` programs. `test_map_kptr`, `test_sk_map_kptr`,
/// `test_map_in_map_kptr` and `test_map_kptr_ref1` to `test_map_kptr_ref3`
/// are `tc` programs; `test_cgrp_map_kptr` a `tp_btf/cgroup_mkdir` program;
/// `test_task_map_kptr` and `test_inode_map_kptr` `lsm/inode_unlink`
/// programs; the others `syscall` programs. Each lookup reads as the
/// foreign [`bpf_map_lookup_elem`] (or [`bpf_map_lookup_percpu_elem`] on CPU
/// 0) on the map and the key 0 the program writes. `prog_tests/map_kptr.c`
/// states `ASSERT_OK_PTR(skel, "map_kptr__open_and_load")`: the kernel
/// loads the sixteen programs. The twelve maps of maps
/// (`DEFINE_MAP_OF_MAP`, `max_entries` 1, a 4-byte key and value) read as
/// statics of the block whose inner map is the map their `values` names.
const _: () = {
    /// `struct map_value` (`progs/map_kptr.c:15`): the untrusted kptr
    /// `unref_ptr` 0 and the referenced kptr `ref_ptr` 8.
    #[repr(C)]
    struct MapValue {
        unref_ptr: KptrUntrusted<kernel::ProgTestRefKfunc>,
        ref_ptr: Kptr<kernel::ProgTestRefKfunc>,
    }

    static CGRP_LS_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGRP_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC)
            .value::<MapValue>();
    static TASK_LS_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC)
            .value::<MapValue>();
    static INODE_LS_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_INODE_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC)
            .value::<MapValue>();
    static SK_LS_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC)
            .value::<MapValue>();
    static HASH_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 16, 1, 0).value::<MapValue>();
    static HASH_MALLOC_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 16, 1, BPF_F_NO_PREALLOC)
            .value::<MapValue>();
    static LRU_HASH_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_HASH, 4, 16, 1, 0).value::<MapValue>();
    static PCPU_HASH_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_HASH, 4, 16, 1, 0).value::<MapValue>();
    static PCPU_HASH_MALLOC_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_HASH, 4, 16, 1, BPF_F_NO_PREALLOC)
            .value::<MapValue>();
    static LRU_PCPU_HASH_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_PERCPU_HASH, 4, 16, 1, 0)
            .value::<MapValue>();
    static ARRAY_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 1, 0).value::<MapValue>();
    static PCPU_ARRAY_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 16, 1, 0).value::<MapValue>();
    static ARRAY_OF_ARRAY_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0).inner(&ARRAY_MAP);
    static ARRAY_OF_HASH_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0).inner(&HASH_MAP);
    static ARRAY_OF_HASH_MALLOC_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&HASH_MALLOC_MAP);
    static ARRAY_OF_LRU_HASH_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&LRU_HASH_MAP);
    static ARRAY_OF_PCPU_ARRAY_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&PCPU_ARRAY_MAP);
    static ARRAY_OF_PCPU_HASH_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&PCPU_HASH_MAP);
    static HASH_OF_ARRAY_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 4, 1, 0).inner(&ARRAY_MAP);
    static HASH_OF_HASH_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 4, 1, 0).inner(&HASH_MAP);
    static HASH_OF_HASH_MALLOC_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 4, 1, 0)
            .inner(&HASH_MALLOC_MAP);
    static HASH_OF_LRU_HASH_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 4, 1, 0).inner(&LRU_HASH_MAP);
    static HASH_OF_PCPU_ARRAY_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 4, 1, 0)
            .inner(&PCPU_ARRAY_MAP);
    static HASH_OF_PCPU_HASH_MAPS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH_OF_MAPS, 4, 4, 1, 0)
            .inner(&PCPU_HASH_MAP);

    #[inline(always)]
    fn probe_ptr(pointer: *const u8, off: isize) -> *const u8 {
        ptr::with_exposed_provenance(offset(probe64(pointer, off)))
    }

    #[inline(always)]
    fn sum_over_100(p: *const u8) -> bool {
        low32(probe32(p, 0))
            .cast_signed()
            .wrapping_add(low32(probe32(p, 4)).cast_signed())
            > 100
    }

    #[inline(always)]
    fn test_kptr_unref(v: *mut u8) {
        let p = load_kptr(v, 0);
        store64(v, 0, address(p));
        if p.is_null() {
            return;
        }
        if sum_over_100(p) {
            return;
        }
        store64(v, 0, address(p));
        store64(v, 0, 0);
    }

    #[inline(always)]
    fn test_kptr_ref(v: *mut u8) {
        let p = load_kptr(v, 8);
        store64(v, 0, address(p));
        if p.is_null() {
            return;
        }
        bpf_kfunc_call_test_ref(kernel_object(p.cast()));
        if sum_over_100(p) {
            return;
        }
        let Some(p) = bpf_kptr_xchg(member!(v, MapValue, ref_ptr), None) else {
            return;
        };
        bpf_kfunc_call_test_ref(&p);
        if sum_over_100(p.as_ptr().cast()) {
            bpf_kfunc_call_test_release(p);
            return;
        }
        store64(v, 0, address(p.as_ptr()));
        bpf_kfunc_call_test_release(p);
        let mut arg: u64 = 0;
        let Some(p) = bpf_kfunc_call_test_acquire(&raw mut arg) else {
            return;
        };
        let Some(p) = bpf_kptr_xchg(member!(v, MapValue, ref_ptr), Some(p))
        else {
            return;
        };
        if sum_over_100(p.as_ptr().cast()) {
            bpf_kfunc_call_test_release(p);
            return;
        }
        bpf_kfunc_call_test_release(p);
    }

    #[inline(always)]
    fn test_kptr(v: *mut u8) {
        test_kptr_unref(v);
        test_kptr_ref(v);
    }

    #[inline(always)]
    fn lookup(map: *const BpfMap) -> *mut u8 {
        let key: i32 = 0;
        bpf_map_lookup_elem(map, (&raw const key).cast())
    }

    #[inline(always)]
    fn lookup_percpu(map: *const BpfMap) -> *mut u8 {
        let key: i32 = 0;
        bpf_map_lookup_percpu_elem(map, (&raw const key).cast(), 0)
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro test($($map:ident),+ => $miss:expr; $body:ident) {
        $(
            let v = lookup($map.cast());
            if v.is_null() {
                return $miss;
            }
            $body(v);
        )+
    }

    #[inline(never)]
    fn test_map_kptr(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let pcpu_array_map = &raw const PCPU_ARRAY_MAP;
        let array_map = &raw const ARRAY_MAP;
        let hash_map = &raw const HASH_MAP;
        let hash_malloc_map = &raw const HASH_MALLOC_MAP;
        let lru_hash_map = &raw const LRU_HASH_MAP;
        let pcpu_hash_map = &raw const PCPU_HASH_MAP;
        test!(
            array_map,
            hash_map,
            hash_malloc_map,
            lru_hash_map,
            pcpu_array_map,
            pcpu_hash_map
            => 0; test_kptr
        );
        0
    }

    #[inline(never)]
    fn test_cgrp_map_kptr(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
    ) -> u64 {
        let cgrp_ls_map = &raw const CGRP_LS_MAP;
        let cgrp = trusted_argument::<kernel::Cgroup>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        );
        let v = bpf_cgrp_storage_get(
            cgrp_ls_map,
            Some(cgrp.get()),
            ptr::null_mut(),
            1,
        );
        if !v.is_null() {
            test_kptr(v);
        }
        0
    }

    #[inline(never)]
    fn test_task_map_kptr(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::InodeUnlink,
        >,
    ) -> u64 {
        let task_ls_map = &raw const TASK_LS_MAP;
        let task = bpf_get_current_task_btf();
        let v = bpf_task_storage_get(task_ls_map, task, ptr::null_mut(), 1);
        if !v.is_null() {
            test_kptr(v);
        }
        bounded(0, -4095, 0)
    }

    #[inline(never)]
    fn test_inode_map_kptr(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::InodeUnlink,
        >,
    ) -> u64 {
        let inode_ls_map = &raw const INODE_LS_MAP;
        let inode: *const u8 = trusted_argument::<kernel::Inode>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr()
        .cast::<u8>();
        let v = bpf_inode_storage_get(inode_ls_map, inode, ptr::null_mut(), 1);
        if !v.is_null() {
            test_kptr(v);
        }
        bounded(0, -4095, 0)
    }

    #[inline(never)]
    fn test_sk_map_kptr(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let sk = kernel_pointer::<SockCommon>(load64(
            ptr::from_ref(context).cast::<u8>(),
            168,
        ));
        let sk_ls_map = &raw const SK_LS_MAP;
        if sk.is_null() {
            return 0;
        }
        let v = bpf_sk_storage_get(sk_ls_map, sk.cast(), ptr::null_mut(), 1);
        if !v.is_null() {
            test_kptr(v);
        }
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro test_in_map($($map_in_map:ident),+) {
        $(
            let map = lookup($map_in_map);
            if map.is_null() {
                return 0;
            }
            let v = lookup(map.cast());
            if v.is_null() {
                return 0;
            }
            test_kptr(v);
        )+
    }

    #[inline(never)]
    fn test_map_in_map_kptr(_context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let array_of_array_maps = &raw const ARRAY_OF_ARRAY_MAPS;
        let array_of_hash_maps = &raw const ARRAY_OF_HASH_MAPS;
        let array_of_hash_malloc_maps = &raw const ARRAY_OF_HASH_MALLOC_MAPS;
        let array_of_lru_hash_maps = &raw const ARRAY_OF_LRU_HASH_MAPS;
        let array_of_pcpu_array_maps = &raw const ARRAY_OF_PCPU_ARRAY_MAPS;
        let array_of_pcpu_hash_maps = &raw const ARRAY_OF_PCPU_HASH_MAPS;
        let hash_of_array_maps = &raw const HASH_OF_ARRAY_MAPS;
        let hash_of_hash_maps = &raw const HASH_OF_HASH_MAPS;
        let hash_of_hash_malloc_maps = &raw const HASH_OF_HASH_MALLOC_MAPS;
        let hash_of_lru_hash_maps = &raw const HASH_OF_LRU_HASH_MAPS;
        let hash_of_pcpu_array_maps = &raw const HASH_OF_PCPU_ARRAY_MAPS;
        let hash_of_pcpu_hash_maps = &raw const HASH_OF_PCPU_HASH_MAPS;
        test_in_map!(
            array_of_array_maps,
            array_of_hash_maps,
            array_of_hash_malloc_maps,
            array_of_lru_hash_maps,
            array_of_pcpu_array_maps,
            array_of_pcpu_hash_maps,
            hash_of_array_maps,
            hash_of_hash_maps,
            hash_of_hash_malloc_maps,
            hash_of_lru_hash_maps,
            hash_of_pcpu_array_maps,
            hash_of_pcpu_hash_maps
        );
        0
    }

    #[inline(always)]
    fn test_map_kptr_ref_pre(v: *mut u8, r#ref: &mut i32) -> i32 {
        let mut arg: u64 = 0;
        let ret;
        let Some(p) = bpf_kfunc_call_test_acquire(&raw mut arg) else {
            return 1;
        };
        *r#ref += 1;
        let p_st = probe_ptr(p.as_ptr().cast(), 16);
        let p = 'end: {
            if low32(probe32(p_st, 24)).cast_signed() != *r#ref {
                ret = 2;
                break 'end p;
            }
            if let Some(p) =
                bpf_kptr_xchg(member!(v, MapValue, ref_ptr), Some(p))
            {
                ret = 3;
                break 'end p;
            }
            if low32(probe32(p_st, 24)).cast_signed() != *r#ref {
                return 4;
            }
            let Some(p) = bpf_kptr_xchg(member!(v, MapValue, ref_ptr), None)
            else {
                return 5;
            };
            bpf_kfunc_call_test_release(p);
            *r#ref -= 1;
            if low32(probe32(p_st, 24)).cast_signed() != *r#ref {
                return 6;
            }
            let Some(p) = bpf_kfunc_call_test_acquire(&raw mut arg) else {
                return 7;
            };
            *r#ref += 1;
            if let Some(p) =
                bpf_kptr_xchg(member!(v, MapValue, ref_ptr), Some(p))
            {
                ret = 8;
                break 'end p;
            }
            if low32(probe32(p_st, 24)).cast_signed() != *r#ref {
                return 9;
            }
            return 0;
        };
        *r#ref -= 1;
        bpf_kfunc_call_test_release(p);
        ret
    }

    #[inline(always)]
    fn test_map_kptr_ref_post(v: *mut u8, r#ref: &i32) -> i32 {
        let p_st = load_kptr(v, 8);
        if p_st.is_null() || low32(probe32(p_st, 24)).cast_signed() != *r#ref {
            return 1;
        }
        let Some(p) = bpf_kptr_xchg(member!(v, MapValue, ref_ptr), None) else {
            return 2;
        };
        if low32(probe32(p_st, 24)).cast_signed() != *r#ref {
            bpf_kfunc_call_test_release(p);
            return 3;
        }
        if let Some(p) = bpf_kptr_xchg(member!(v, MapValue, ref_ptr), Some(p)) {
            bpf_kfunc_call_test_release(p);
            return 4;
        }
        if low32(probe32(p_st, 24)).cast_signed() != *r#ref {
            return 5;
        }
        0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro test_ref($lookup:ident: $($map:ident),+ => $body:ident($ref:expr)) {
        $(
            let v = $lookup($map.cast::<BpfMap>());
            if v.is_null() {
                return u64::MAX;
            }
            let ret = $body(v, $ref);
            if ret != 0 {
                return i64::from(ret).cast_unsigned();
            }
        )+
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn test_map_kptr_ref1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        r#ref: &mut i32,
    ) -> u64 {
        let pcpu_array_map = &raw const PCPU_ARRAY_MAP;
        let array_map = &raw const ARRAY_MAP;
        let hash_map = &raw const HASH_MAP;
        let hash_malloc_map = &raw const HASH_MALLOC_MAP;
        let lru_hash_map = &raw const LRU_HASH_MAP;
        let pcpu_hash_map = &raw const PCPU_HASH_MAP;
        let pcpu_hash_malloc_map = &raw const PCPU_HASH_MALLOC_MAP;
        let lru_pcpu_hash_map = &raw const LRU_PCPU_HASH_MAP;
        let val = [0_u8; 16];
        let key: i32 = 0;
        bpf_map_update_elem(hash_map, (&raw const key).cast(), val.as_ptr(), 0);
        bpf_map_update_elem(
            hash_malloc_map,
            (&raw const key).cast(),
            val.as_ptr(),
            0,
        );
        bpf_map_update_elem(
            lru_hash_map,
            (&raw const key).cast(),
            val.as_ptr(),
            0,
        );
        bpf_map_update_elem(
            pcpu_hash_map,
            (&raw const key).cast(),
            val.as_ptr(),
            0,
        );
        bpf_map_update_elem(
            pcpu_hash_malloc_map,
            (&raw const key).cast(),
            val.as_ptr(),
            0,
        );
        bpf_map_update_elem(
            lru_pcpu_hash_map,
            (&raw const key).cast(),
            val.as_ptr(),
            0,
        );
        test_ref!(lookup: array_map, hash_map, hash_malloc_map, lru_hash_map => test_map_kptr_ref_pre(r#ref));
        test_ref!(
            lookup_percpu: pcpu_array_map, pcpu_hash_map, pcpu_hash_malloc_map, lru_pcpu_hash_map
            => test_map_kptr_ref_pre(r#ref)
        );
        0
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn test_map_kptr_ref2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        r#ref: &i32,
    ) -> u64 {
        let pcpu_array_map = &raw const PCPU_ARRAY_MAP;
        let array_map = &raw const ARRAY_MAP;
        let hash_map = &raw const HASH_MAP;
        let hash_malloc_map = &raw const HASH_MALLOC_MAP;
        let lru_hash_map = &raw const LRU_HASH_MAP;
        let pcpu_hash_map = &raw const PCPU_HASH_MAP;
        let pcpu_hash_malloc_map = &raw const PCPU_HASH_MALLOC_MAP;
        let lru_pcpu_hash_map = &raw const LRU_PCPU_HASH_MAP;
        test_ref!(lookup: array_map, hash_map, hash_malloc_map, lru_hash_map => test_map_kptr_ref_post(r#ref));
        test_ref!(
            lookup_percpu: pcpu_array_map, pcpu_hash_map, pcpu_hash_malloc_map, lru_pcpu_hash_map
            => test_map_kptr_ref_post(r#ref)
        );
        0
    }

    #[inline(never)]
    fn test_map_kptr_ref3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        r#ref: &mut i32,
    ) -> u64 {
        let mut sp: u64 = 0;
        let Some(p) = bpf_kfunc_call_test_acquire(&raw mut sp) else {
            return 1;
        };
        *r#ref += 1;
        if p.cnt != *r#ref {
            bpf_kfunc_call_test_release(p);
            return 2;
        }
        bpf_kfunc_call_test_release(p);
        *r#ref -= 1;
        0
    }

    #[inline(always)]
    fn read_ref_count(num_of_refs: &mut i32) -> i32 {
        let mut arg: u64 = 0;
        let Some(p) = bpf_kfunc_call_test_acquire(&raw mut arg) else {
            return 1;
        };
        *num_of_refs = p.cnt;
        bpf_kfunc_call_test_release(p);
        0
    }

    #[inline(never)]
    fn count_ref(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        num_of_refs: &mut i32,
    ) -> u64 {
        sleepable();
        i64::from(read_ref_count(num_of_refs)).cast_unsigned()
    }

    #[inline(always)]
    fn stash_ref_ptr(v: *mut u8) -> i32 {
        let mut arg: u64 = 0;
        let Some(p) = bpf_kfunc_call_test_acquire(&raw mut arg) else {
            return 1;
        };
        let old = bpf_kptr_xchg(member!(v, MapValue, ref_ptr), Some(p));
        if let Some(old) = old {
            bpf_kfunc_call_test_release(old);
            let old = bpf_kptr_xchg(member!(v, MapValue, ref_ptr), None);
            if let Some(old) = old {
                bpf_kfunc_call_test_release(old);
            }
            return 2;
        }
        0
    }

    #[inline(always)]
    fn check_refs(expected: i32, num_of_refs: &mut i32) -> i32 {
        let ret = read_ref_count(num_of_refs);
        if ret != 0 {
            return ret;
        }
        if *num_of_refs == expected { 0 } else { 3 }
    }

    #[inline(never)]
    fn test_array_map_update_kptr(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        num_of_refs: &mut i32,
    ) -> u64 {
        sleepable();
        let array_map = &raw const ARRAY_MAP;
        let init = [0_u8; 16];
        let key: i32 = 0;
        let v = lookup(&ARRAY_MAP);
        if v.is_null() {
            return 1;
        }
        let ret = stash_ref_ptr(v);
        if ret != 0 {
            return i64::from(ret).cast_unsigned();
        }
        let ret = check_refs(3, num_of_refs);
        if ret != 0 {
            return i64::from(ret).cast_unsigned();
        }
        if bpf_map_update_elem(
            array_map,
            (&raw const key).cast(),
            init.as_ptr(),
            2,
        )
        .cast_signed()
            != 0
        {
            return 4;
        }
        i64::from(check_refs(3, num_of_refs)).cast_unsigned()
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro hash_update_kptr($($name:ident: $map:ident;)+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
                num_of_refs: &mut i32,
            ) -> u64 {
                sleepable();
                let map = &raw const $map;
                let init = [0_u8; 16];
                let key: i32 = 0;
                if bpf_map_update_elem(map, (&raw const key).cast(), init.as_ptr(), 1).cast_signed() != 0 {
                    return 1;
                }
                let v = lookup(map);
                if v.is_null() {
                    return 2;
                }
                let ret = stash_ref_ptr(v);
                if ret != 0 {
                    return i64::from(ret).cast_unsigned();
                }
                let ret = check_refs(3, num_of_refs);
                if ret != 0 {
                    return i64::from(ret).cast_unsigned();
                }
                if bpf_map_update_elem(map, (&raw const key).cast(), init.as_ptr(), 2).cast_signed() != 0 {
                    return 4;
                }
                i64::from(check_refs(3, num_of_refs)).cast_unsigned()
            }
        )+
    }

    hash_update_kptr! {
        test_hash_map_update_kptr: HASH_MAP;
        test_hash_malloc_map_update_kptr: HASH_MALLOC_MAP;
    }

    #[inline(never)]
    fn test_ls_map_kptr_ref1(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        r#ref: &mut i32,
    ) -> u64 {
        sleepable();
        let task_ls_map = &raw const TASK_LS_MAP;
        let current = bpf_get_current_task_btf();
        let v = bpf_task_storage_get(task_ls_map, current, ptr::null_mut(), 0);
        if !v.is_null() {
            return 150;
        }
        let v = bpf_task_storage_get(task_ls_map, current, ptr::null_mut(), 1);
        if v.is_null() {
            return 200;
        }
        i64::from(test_map_kptr_ref_pre(v, r#ref)).cast_unsigned()
    }

    #[inline(never)]
    fn test_ls_map_kptr_ref2(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        r#ref: &i32,
    ) -> u64 {
        sleepable();
        let task_ls_map = &raw const TASK_LS_MAP;
        let current = bpf_get_current_task_btf();
        let v = bpf_task_storage_get(task_ls_map, current, ptr::null_mut(), 0);
        if v.is_null() {
            return 200;
        }
        i64::from(test_map_kptr_ref_post(v, r#ref)).cast_unsigned()
    }

    #[inline(never)]
    fn test_ls_map_kptr_ref_del(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
    ) -> u64 {
        sleepable();
        let task_ls_map = &raw const TASK_LS_MAP;
        let current = bpf_get_current_task_btf();
        let v = bpf_task_storage_get(task_ls_map, current, ptr::null_mut(), 0);
        if v.is_null() {
            return 200;
        }
        if load_kptr(v, 8).is_null() {
            return 300;
        }
        bpf_task_storage_delete(task_ls_map, current)
    }

    pending!(
        test_map_kptr,
        test_cgrp_map_kptr,
        test_task_map_kptr,
        test_inode_map_kptr,
        test_sk_map_kptr,
        test_map_in_map_kptr,
        test_map_kptr_ref1,
        test_map_kptr_ref2,
        test_map_kptr_ref3,
        count_ref,
        test_array_map_update_kptr,
        test_hash_map_update_kptr,
        test_hash_malloc_map_update_kptr,
        test_ls_map_kptr_ref1,
        test_ls_map_kptr_ref2,
        test_ls_map_kptr_ref_del,
        => [LinuxSafe, XDP]
    );
};

/// `progs/local_kptr_stash.c:78` to `:283`, the `tc` programs
/// `local_kptr_stash__open_and_load` loads together over `some_nodes` (two
/// 40-byte `struct map_value`: `not_kptr` 0, the `__kptr` fields `val` 8,
/// `node` 16, `plain` 24 and `local_root` 32) and `refcounted_node_stash`
/// (ten 16-byte `struct stash`: `l` 0, the `__kptr` `stashed` 8), with the
/// allocated types `struct node_data` (`key` 0, `data` 8, the `__kptr`
/// `stashed_in_local_kptr` 16, `node` 24), `struct plain_local` (`key` 0,
/// `data` 8), `struct local_with_root` (`key` 0, `l` 8, `r` 16) and `struct
/// refcounted_node` (`data` 0, `rb_node` 8, `refcount` 40), each
/// `bpf_core_type_id_local` the loader writes an argument `<type>_id`: the
/// static `create_and_stash(idx, val)` stashes a `plain_local` into a new
/// `node_data` of key `val` and the node into `some_nodes[idx]`;
/// `stash_rb_nodes` runs it for 0 and 1; `stash_plain` stashes a
/// `plain_local` of key 41; `stash_local_with_root` adds a new `node_data`
/// into the tree of a new `local_with_root` under its lock (`less` compares
/// the keys of `container_of` the nodes) and stashes the root;
/// `unstash_rb_node` takes the node of `some_nodes[1]` and its inner
/// `plain_local` and returns the key; `stash_test_ref_kfunc` releases the
/// object it takes out of `val`; `refcount_acquire_without_unstash` takes
/// one more reference to the stashed `refcounted_node` and returns its
/// `data`; and `stash_refcounted_node` stashes a new `refcounted_node` of
/// `data` 42. `prog_tests/local_kptr_stash.c` states `ASSERT_OK_PTR(skel,
/// "local_kptr_stash__open_and_load")`: the kernel loads the seven programs.
const _: () = {
    /// `struct plain_local` (`progs/local_kptr_stash.c`, 16 bytes): `key` 0,
    /// `data` 8.
    #[repr(C)]
    struct PlainLocal {
        key: i64,
        data: i64,
    }

    /// `struct node_data` (`progs/local_kptr_stash.c`, 56 bytes): `key` 0,
    /// `data` 8, `stashed_in_local_kptr` 16, `node` 24.
    #[repr(C)]
    struct NodeData {
        key: i64,
        data: i64,
        stashed_in_local_kptr: Kptr<PlainLocal>,
        node: BpfRbNode,
    }

    /// `struct local_with_root` (`progs/local_kptr_stash.c`, 32 bytes): `key`
    /// 0, `l` 8, `r` 16.
    #[repr(C)]
    struct LocalWithRoot {
        key: i64,
        l: BpfSpinLock,
        r: BpfRbRoot<NodeData, { core::mem::offset_of!(NodeData, node) }>,
    }

    /// `struct map_value` (`progs/local_kptr_stash.c`, 40 bytes): `not_kptr` 0,
    /// `val` 8, `node` 16, `plain` 24, `local_root` 32.
    #[repr(C)]
    struct MapValue {
        not_kptr: u64,
        val: Kptr<kernel::ProgTestRefKfunc>,
        node: Kptr<NodeData>,
        plain: Kptr<PlainLocal>,
        local_root: Kptr<LocalWithRoot>,
    }

    /// `struct refcounted_node` (`progs/local_kptr_stash.c`, 48 bytes):
    /// `data` 0, `rb_node` 8, `refcount` 40.
    #[repr(C)]
    struct RefcountedNode {
        data: i64,
        rb_node: BpfRbNode,
        refcount: BpfRefcount,
    }

    /// `struct stash` (`progs/local_kptr_stash.c`, 16 bytes): `l` 0,
    /// `stashed` 8, the value of `refcounted_node_stash`.
    #[repr(C)]
    struct Stash {
        l: BpfSpinLock,
        stashed: Kptr<RefcountedNode>,
    }

    static SOME_NODES: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 40, 2, 0).value::<MapValue>();

    extern "C" fn less(a: *mut u8, b: *const u8) -> bool {
        let node_a = a.wrapping_sub(24);
        let node_b = b.wrapping_sub(24);
        load64(node_a, 0).cast_signed() < load64(node_b, 0).cast_signed()
    }

    #[inline(never)]
    fn create_and_stash(
        idx: i32,
        val: i32,
        plain_local_id: u64,
        node_data_id: u64,
    ) -> i32 {
        let mapval =
            bpf_map_lookup_elem(&raw const SOME_NODES, (&raw const idx).cast());
        if mapval.is_null() {
            return 1;
        }
        let Some(inner_local_kptr) = bpf_obj_new(plain_local_id) else {
            return 2;
        };
        let inner_local_kptr = inner_local_kptr.cast::<PlainLocal>();
        let Some(res) = bpf_obj_new(node_data_id) else {
            bpf_obj_drop(inner_local_kptr.cast());
            return 3;
        };
        let res = res.cast::<NodeData>();
        store64(
            res.as_ptr().cast_mut().cast(),
            0,
            i64::from(val).cast_unsigned(),
        );
        let inner_local_kptr = bpf_kptr_xchg(
            member!(res.as_ptr().cast_mut(), NodeData, stashed_in_local_kptr),
            Some(inner_local_kptr),
        );
        if let Some(inner_local_kptr) = inner_local_kptr {
            bpf_obj_drop(inner_local_kptr.cast());
            bpf_obj_drop(res.cast());
            return 4;
        }
        let res = bpf_kptr_xchg(member!(mapval, MapValue, node), Some(res));
        if let Some(res) = res {
            bpf_obj_drop(res.cast());
        }
        0
    }

    #[inline(never)]
    fn stash_rb_nodes(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        plain_local_id: u64,
        node_data_id: u64,
    ) -> u64 {
        let ret = create_and_stash(0, 41, plain_local_id, node_data_id);
        if ret != 0 {
            return i64::from(ret).cast_unsigned();
        }
        i64::from(create_and_stash(1, 42, plain_local_id, node_data_id))
            .cast_unsigned()
    }

    #[inline(never)]
    fn stash_plain(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        mapval: Option<&mut MapValue>,
        plain_local_id: u64,
    ) -> u64 {
        let _idx: i32 = 0;
        let Some(mapval) = mapval else {
            return 1;
        };
        let Some(res) = bpf_obj_new(plain_local_id) else {
            return 1;
        };
        let res = res.cast::<PlainLocal>();
        store64(res.as_ptr().cast_mut().cast(), 0, 41);
        let res = bpf_kptr_xchg(&raw mut mapval.plain, Some(res));
        if let Some(res) = res {
            bpf_obj_drop(res.cast());
        }
        0
    }

    #[inline(never)]
    fn stash_local_with_root(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        mapval: Option<&mut MapValue>,
        local_with_root_id: u64,
        node_data_id: u64,
    ) -> u64 {
        let _idx: i32 = 0;
        let Some(mapval) = mapval else {
            return 1;
        };
        let Some(res) = bpf_obj_new(local_with_root_id) else {
            return 2;
        };
        let res = res.cast::<LocalWithRoot>();
        store64(res.as_ptr().cast_mut().cast(), 0, 41);
        let Some(n) = bpf_obj_new(node_data_id) else {
            bpf_obj_drop(res.cast());
            return 3;
        };
        let n = n.cast::<NodeData>();
        bpf_spin_lock(
            member!(res.as_ptr().cast_mut(), LocalWithRoot, l).cast(),
        );
        bpf_rbtree_add(
            member!(res.as_ptr().cast_mut(), LocalWithRoot, r),
            n,
            less,
        );
        bpf_spin_unlock(
            member!(res.as_ptr().cast_mut(), LocalWithRoot, l).cast(),
        );
        let res = bpf_kptr_xchg(&raw mut mapval.local_root, Some(res));
        if let Some(res) = res {
            bpf_obj_drop(res.cast());
            return 4;
        }
        0
    }

    #[inline(never)]
    fn unstash_rb_node(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        mapval: Option<&mut MapValue>,
    ) -> u64 {
        let inner_local_kptr: Option<Referenced<'static, PlainLocal>> = None;
        let _key: i32 = 1;
        let Some(mapval) = mapval else {
            return 1;
        };
        let res = bpf_kptr_xchg(&raw mut mapval.node, None);
        if let Some(res) = res {
            let inner_local_kptr = bpf_kptr_xchg(
                member!(
                    res.as_ptr().cast_mut(),
                    NodeData,
                    stashed_in_local_kptr
                ),
                inner_local_kptr,
            );
            let Some(inner_local_kptr) = inner_local_kptr else {
                bpf_obj_drop(res.cast());
                return 1;
            };
            bpf_obj_drop(inner_local_kptr.cast());
            let retval = res.key.cast_unsigned();
            bpf_obj_drop(res.cast());
            return retval;
        }
        1
    }

    #[inline(never)]
    fn stash_test_ref_kfunc(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        mapval: Option<&mut MapValue>,
    ) -> u64 {
        let _key: i32 = 0;
        let Some(mapval) = mapval else {
            return 1;
        };
        let res = bpf_kptr_xchg(&raw mut mapval.val, None);
        if let Some(res) = res {
            bpf_kfunc_call_test_release(res);
        }
        0
    }

    #[inline(never)]
    fn refcount_acquire_without_unstash(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        s: Option<&mut Stash>,
    ) -> u64 {
        let Some(s) = s else {
            return 1;
        };
        let s = ptr::from_mut(s).cast::<u8>();
        if load_kptr(s, 8).is_null() {
            return 2;
        }
        let Some(p) = bpf_refcount_acquire(load_kptr(s, 8)) else {
            return 3;
        };
        let ret: i32 = if load_kptr(s, 8).is_null() {
            -1
        } else {
            low32(load64(load_kptr(s, 8), 0)).cast_signed()
        };
        bpf_obj_drop(p);
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn stash_refcounted_node(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        s: Option<&mut Stash>,
        refcounted_node_id: u64,
    ) -> u64 {
        let _key: i32 = 0;
        let Some(s) = s else {
            return 1;
        };
        let Some(p) = bpf_obj_new(refcounted_node_id) else {
            return 2;
        };
        let p = p.cast::<RefcountedNode>();
        store64(p.as_ptr().cast_mut().cast(), 0, 42);
        let p = bpf_kptr_xchg(&raw mut s.stashed, Some(p));
        if let Some(p) = p {
            bpf_obj_drop(p.cast());
            return 3;
        }
        0
    }

    pending!(
        stash_rb_nodes,
        stash_plain,
        stash_local_with_root,
        unstash_rb_node,
        stash_test_ref_kfunc,
        refcount_acquire_without_unstash,
        stash_refcounted_node,
        => [LinuxSafe, XDP]
    );
};

/// `progs/kptr_xchg_inline.c:18` to `:38`, `kptr_xchg_inline`: a `tc`
/// program that exchanges null into the `.bss.kptr` global `ptr` (a
/// `__kptr` to the 32-byte `struct bin_data`) and drops the object it takes
/// out through `bpf_obj_drop_impl(r0, 0)`, returning 0.
/// `prog_tests/kptr_xchg_inline.c` states `ASSERT_OK_PTR(skel, "open_load")`
/// on `kptr_xchg_inline__open_and_load()`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn kptr_xchg_inline(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        ptr: &mut [u8; 8],
    ) -> u64 {
        let r0 = raw::bpf_kptr_xchg(ptr.as_mut_ptr(), core::ptr::null_mut());
        if !r0.is_null() {
            bpf_obj_drop_impl(
                Referenced::from_raw(r0.cast()),
                core::ptr::null_mut(),
            );
        }
        0
    }

    pending!(kptr_xchg_inline => [LinuxSafe, XDP]);
};

/// `bpf_for(i, start, end) body`: a `bpf_iter_num` iterator over `start` to
/// `end`, each step answering the next number, checked against the range.
#[rustc_macro_transparency = "semiopaque"]
macro bpf_for($i:ident in $start:expr, $end:expr => $body:block) {{
    let mut it = core::mem::MaybeUninit::<u64>::uninit();
    let it = it.as_mut_ptr().cast::<u8>();
    bpf_iter_num_new(
        it,
        i64::from($start).cast_unsigned(),
        i64::from($end).cast_unsigned(),
    );
    loop {
        let t = bpf_iter_num_next(it);
        if t.is_null() {
            break;
        }
        let $i = low32(load32(t, 0)).cast_signed();
        if !($start..$end).contains(&$i) {
            break;
        }
        $body
    }
    bpf_iter_num_destroy(it);
}}

/// `progs/map_kptr_race.c:41` to `:195`, the programs over the `__kptr`
/// `ref_ptr` (0) of the 8-byte `struct map_value` of `race_hash_map`,
/// `race_percpu_hash_map` and `race_sk_ls_map`: `test_htab_leak` and
/// `test_sk_ls_leak` (a `tc` and a `tp_btf/inet_sock_set_state` program)
/// stash an acquired object into the value, delete the element and stash
/// another into the value they still hold; `test_percpu_htab_leak` gathers
/// the per-CPU values of the key 0 for `i` below the `.rodata` `nr_cpus`
/// into the 16 slots of a frame array, deletes the element and fills each
/// through the static `fill_percpu_kptr`; `map_put`, `htab_map_free` and
/// `sk_map_free` (`fentry/bpf_map_put` and two `fexit` programs) record the
/// map of `target_map_id` (`id` 84 of `struct bpf_map`) and its free; and
/// `count_ref` reads `cnt` (24) of an acquired object into `num_of_refs`.
/// `prog_tests/map_kptr_race.c` states `ASSERT_OK_PTR(skel, "open_and_load")`
/// on `map_kptr_race__open_and_load()` (`nr_cpus` 0) and `ASSERT_OK(ret,
/// "load")` on the load that freezes `nr_cpus` at
/// `libbpf_num_possible_cpus()` capped at 16, which the body takes as
/// `nr_cpus.clamp(0, 16)`: the kernel loads the seven programs.
const _: () = {
    /// `struct map_value` (`progs/map_kptr_race.c`, 8 bytes): `ref_ptr` 0.
    #[repr(C)]
    struct MapValue {
        ref_ptr: Kptr<kernel::ProgTestRefKfunc>,
    }

    static RACE_HASH_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 1, BPF_F_NO_PREALLOC)
            .value::<MapValue>();
    static RACE_PERCPU_HASH_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_HASH, 4, 8, 1, BPF_F_NO_PREALLOC)
            .value::<MapValue>();
    static RACE_SK_LS_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC)
            .value::<MapValue>();

    #[inline(always)]
    fn stash_acquired(v: *mut u8) -> bool {
        let mut arg: u64 = 0;
        let Some(p) = bpf_kfunc_call_test_acquire(&raw mut arg) else {
            return false;
        };
        let old = bpf_kptr_xchg(member!(v, MapValue, ref_ptr), Some(p));
        if let Some(old) = old {
            bpf_kfunc_call_test_release(old);
        }
        true
    }

    #[inline(never)]
    fn test_htab_leak(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        v: Option<&mut [u8; 8]>,
    ) -> u64 {
        let race_hash_map = &raw const RACE_HASH_MAP;
        let val = [0_u8; 8];
        let key: i32 = 0;
        if bpf_map_update_elem(
            race_hash_map,
            (&raw const key).cast(),
            val.as_ptr(),
            0,
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        let Some(v) = v else {
            return 2;
        };
        if !stash_acquired(v.as_mut_ptr()) {
            return 3;
        }
        bpf_map_delete_elem(race_hash_map, (&raw const key).cast());
        if !stash_acquired(v.as_mut_ptr()) {
            return 4;
        }
        0
    }

    #[inline(never)]
    fn fill_percpu_kptr(v: *mut u8) -> i32 {
        if !stash_acquired(v) {
            return 1;
        }
        0
    }

    #[inline(never)]
    fn test_percpu_htab_leak(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        nr_cpus: i32,
    ) -> u64 {
        let race_percpu_hash_map = &raw const RACE_PERCPU_HASH_MAP;
        let nr_cpus = nr_cpus.clamp(0, 16);
        let mut arr: [*mut u8; 16] = [ptr::null_mut(); 16];
        let val = [0_u8; 8];
        let key: i32 = 0;
        if bpf_map_update_elem(
            race_percpu_hash_map,
            (&raw const key).cast(),
            val.as_ptr(),
            0,
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        let mut i: i32 = 0;
        while i < nr_cpus {
            let v = bpf_map_lookup_percpu_elem(
                race_percpu_hash_map,
                (&raw const key).cast(),
                u64::from(i.cast_unsigned()),
            );
            if v.is_null() {
                return 2;
            }
            arr[offset(i64::from(i).cast_unsigned())] = v;
            i += 1;
        }
        bpf_map_delete_elem(race_percpu_hash_map, (&raw const key).cast());
        let mut i: i32 = 0;
        while i < nr_cpus {
            let v = arr[offset(i64::from(i).cast_unsigned())];
            if fill_percpu_kptr(v) != 0 {
                return 3;
            }
            i += 1;
        }
        0
    }

    #[inline(never)]
    fn test_sk_ls_leak(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        sk_ls_leak_done: &mut i32,
    ) -> u64 {
        let race_sk_ls_map = &raw const RACE_SK_LS_MAP;
        let sk: *const u8 = trusted_argument::<kernel::Sock>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr()
        .cast::<u8>();
        let newstate = low32(load64(ptr::from_ref(context).cast::<u8>(), 16))
            .cast_signed();
        if newstate != 2 {
            return 0;
        }
        if *sk_ls_leak_done != 0 {
            return 0;
        }
        let v =
            bpf_sk_storage_get(race_sk_ls_map, sk.cast(), ptr::null_mut(), 1);
        if v.is_null() {
            return 0;
        }
        if !stash_acquired(v) {
            return 0;
        }
        bpf_sk_storage_delete(race_sk_ls_map, sk.cast());
        if !stash_acquired(v) {
            return 0;
        }
        *sk_ls_leak_done = 1;
        0
    }

    #[inline(never)]
    fn map_put(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        target_map_id: &i32,
        target_map_ptr: &mut i64,
    ) -> u64 {
        let map = kernel_pointer::<kernel::BpfMap>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        if *target_map_id != 0
            && btf_member::<_, u32>(map, field!(BpfMap, id))
                == target_map_id.cast_unsigned()
        {
            *target_map_ptr = address(map).cast_signed();
        }
        0
    }

    #[inline(never)]
    fn htab_map_free(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        target_map_ptr: &i64,
        map_freed: &mut i32,
    ) -> u64 {
        let map = kernel_pointer::<kernel::BpfMap>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        if *target_map_ptr != 0 && address(map).cast_signed() == *target_map_ptr
        {
            *map_freed = 1;
        }
        0
    }

    #[inline(never)]
    fn sk_map_free(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        target_map_ptr: &i64,
        map_freed: &mut i32,
    ) -> u64 {
        let map = kernel_pointer::<kernel::BpfMap>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        if *target_map_ptr != 0 && address(map).cast_signed() == *target_map_ptr
        {
            *map_freed = 1;
        }
        0
    }

    #[inline(never)]
    fn count_ref(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        num_of_refs: &mut i32,
    ) -> u64 {
        sleepable();
        let mut arg: u64 = 0;
        let Some(p) = bpf_kfunc_call_test_acquire(&raw mut arg) else {
            return 1;
        };
        *num_of_refs = p.cnt;
        bpf_kfunc_call_test_release(p);
        0
    }

    pending!(
        htab_map_free,
        sk_map_free,
        => [LinuxSafe, XDP]
    );
    pending!(
        test_htab_leak,
        test_percpu_htab_leak,
        test_sk_ls_leak,
        map_put,
        count_ref,
        => [LinuxSafe, XDP]
    );
};

/// `progs/percpu_alloc_array.c:24` to `:220` over `array` (one 16-byte
/// `struct elem`: `sum` 0, the `__percpu_kptr` `pc` 8 to the 24-byte `struct
/// val_t`: `b` 0, `c` 8, `d` 16) and the `.rodata` `nr_cpus`:
/// `test_array_map_1` stashes a new per-CPU object into `pc`;
/// `test_array_map_2` stores `c = 1` and `d = 2` into the CPU 0 copy of
/// `pc` that `bpf_per_cpu_ptr` answers; `test_array_map_3` sums `c` of every
/// copy and keeps `d` of CPU 0 for the task of `my_pid`; `test_array_map_4`
/// drops the object it exchanges out of `pc`; `test_array_map_10`, an
/// `fentry.s` program, does all of it inside an RCU read region; and
/// `cgroup_egress`, a `cgroup_skb/egress` program, stores 1 into the
/// `bpf_get_local_storage` of `percpu_cgroup_storage` and returns 1.
/// `prog_tests/percpu_alloc.c` states `ASSERT_OK(err,
/// "percpu_alloc_array__load")` on the load of `test_array_map_1` to
/// `test_array_map_4` and on the load of `test_array_map_10` (each beside
/// `cgroup_egress`, with `nr_cpus` at `libbpf_num_possible_cpus()`, an
/// argument of the body), and `ASSERT_OK_PTR(skel,
/// "percpu_alloc_array__open_and_load")`: the kernel loads the six
/// programs. `test_percpu_array` (`?fentry`) stays outside every load of the
/// selftests.
const _: () = {
    /// `struct val_t` (`progs/percpu_alloc_array.c`, 24 bytes): `b` 0, `c`
    /// 8, `d` 16.
    #[repr(C)]
    struct ValT {
        b: i64,
        c: i64,
        d: i64,
    }

    /// `struct elem` (`progs/percpu_alloc_array.c`, 16 bytes): `sum` 0 and
    /// the per-CPU kptr `pc` 8, the value BTF of `array`.
    #[repr(C)]
    struct Elem {
        sum: i64,
        pc: PercpuKptr<ValT>,
    }

    static PERCPU_CGROUP_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE, 16, 4, 0, 0);

    #[inline(never)]
    fn test_array_map_1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        e: Option<&mut Elem>,
        val_t_id: u64,
    ) -> u64 {
        let _index: i32 = 0;
        let Some(e) = e else {
            return 0;
        };
        let Some(p) = bpf_percpu_obj_new(val_t_id) else {
            return 0;
        };
        let p = bpf_kptr_xchg(&raw mut e.pc, Some(p.cast()));
        if let Some(p) = p {
            bpf_percpu_obj_drop(p.cast());
        }
        0
    }

    #[inline(never)]
    fn test_array_map_2(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        e: Option<&mut Elem>,
    ) -> u64 {
        let _index: i32 = 0;
        let Some(e) = e else {
            return 0;
        };
        let p = load_kptr(ptr::from_ref(e).cast(), 8);
        if p.is_null() {
            return 0;
        }
        let v = bpf_per_cpu_ptr(p, 0);
        if v.is_null() {
            return 0;
        }
        store64(v, 8, 1);
        store64(v, 16, 2);
        0
    }

    #[inline(always)]
    fn summarize(
        p: *const u8,
        nr_cpus: i32,
        cpu0_field_d: &mut i32,
        sum_field_c: &mut i32,
    ) {
        bpf_for!(i in 0, nr_cpus => {
            let v = bpf_per_cpu_ptr(p, u64::from(i.cast_unsigned()));
            if !v.is_null() {
                if i == 0 {
                    *cpu0_field_d = low32(load64(v, 16)).cast_signed();
                }
                *sum_field_c = sum_field_c.wrapping_add(low32(load64(v, 8)).cast_signed());
            }
        });
    }

    #[inline(never)]
    fn test_array_map_3(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid_tgid: u64,
        my_pid: &i32,
        e: Option<&mut Elem>,
        nr_cpus: i32,
        cpu0_field_d: &mut i32,
        sum_field_c: &mut i32,
    ) -> u64 {
        let _index: i32 = 0;
        if pid_tgid >> 32 != i64::from(*my_pid).cast_unsigned() {
            return 0;
        }
        let Some(e) = e else {
            return 0;
        };
        let p = load_kptr(ptr::from_ref(e).cast(), 8);
        if p.is_null() {
            return 0;
        }
        summarize(p, nr_cpus, cpu0_field_d, sum_field_c);
        0
    }

    #[inline(never)]
    fn test_array_map_4(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        e: Option<&mut Elem>,
    ) -> u64 {
        let _index: i32 = 0;
        let Some(e) = e else {
            return 0;
        };
        let p = bpf_kptr_xchg(&raw mut e.pc, None);
        if let Some(p) = p {
            bpf_percpu_obj_drop(p.cast());
        }
        0
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn test_array_map_10(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid_tgid: u64,
        my_pid: &i32,
        e: Option<&mut Elem>,
        val_t_id: u64,
        nr_cpus: i32,
        cpu0_field_d: &mut i32,
        sum_field_c: &mut i32,
    ) -> u64 {
        sleepable();
        let _index: i32 = 0;
        if pid_tgid >> 32 != i64::from(*my_pid).cast_unsigned() {
            return 0;
        }
        let Some(e) = e else {
            return 0;
        };
        bpf_rcu_read_lock();
        'out: {
            let mut p = load_kptr(ptr::from_ref(e).cast(), 8);
            if p.is_null() {
                p = bpf_percpu_obj_new(val_t_id)
                    .map_or(ptr::null_mut(), Referenced::into_raw)
                    .cast::<u8>();
                if p.is_null() {
                    break 'out;
                }
                let p1 = raw::bpf_kptr_xchg((&raw mut e.pc).cast(), p);
                if !p1.is_null() {
                    bpf_percpu_obj_drop(Referenced::from_raw(p1.cast()));
                }
            }
            let v = bpf_this_cpu_ptr(p);
            store64(v, 8, 3);
            let v = bpf_this_cpu_ptr(p);
            store64(v, 8, 0);
            let v = bpf_per_cpu_ptr(p, 0);
            if v.is_null() {
                break 'out;
            }
            store64(v, 8, 1);
            store64(v, 16, 2);
            let p1 =
                raw::bpf_kptr_xchg((&raw mut e.pc).cast(), ptr::null_mut());
            if p1.is_null() {
                break 'out;
            }
            summarize(p, nr_cpus, cpu0_field_d, sum_field_c);
            bpf_percpu_obj_drop(Referenced::from_raw(p1.cast()));
        }
        bpf_rcu_read_unlock();
        0
    }

    #[inline(never)]
    fn cgroup_egress(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
    ) -> u64 {
        let percpu_cgroup_storage = &raw const PERCPU_CGROUP_STORAGE;
        let val = bpf_get_local_storage(percpu_cgroup_storage, 0);
        store32(val, 0, 1);
        bounded(1, 0, 1)
    }

    holds!(cgroup_egress => [LinuxSafe, XDP]);
    pending!(
        test_array_map_1,
        test_array_map_2,
        test_array_map_3,
        test_array_map_4,
        test_array_map_10,
        => [LinuxSafe, XDP]
    );
};

/// `progs/percpu_alloc_cgrp_local_storage.c:21` to `:107`, the `fentry`
/// programs over the cgroup storage `cgrp` (16-byte `struct elem`, `pc` 8)
/// of `task->cgroups->dfl_cgrp` (`cgroups` 2768 of `struct task_struct`, a
/// raw pointer argument, `dfl_cgrp` 128 of `struct css_set`):
/// `test_cgrp_local_storage_1` stashes a new per-CPU `struct val_t` into
/// `pc` of the storage it creates, `test_cgrp_local_storage_2` stores `c =
/// 1` and `d = 2` into the CPU 0 copy, and `test_cgrp_local_storage_3` sums
/// `c` of every copy below the `.rodata` `nr_cpus` and keeps `d` of CPU 0
/// for the task of `my_pid`. `prog_tests/percpu_alloc.c` states
/// `ASSERT_OK(err, "percpu_alloc_cgrp_local_storage__load")`: the kernel
/// loads the three programs.
const _: () = {
    /// `struct val_t` (`progs/percpu_alloc_cgrp_local_storage.c:3`, 24
    /// bytes): `b` 0, `c` 8, `d` 16.
    #[repr(C)]
    struct ValT {
        b: i64,
        c: i64,
        d: i64,
    }

    /// `struct elem` (`progs/percpu_alloc_cgrp_local_storage.c:7`, 16 bytes):
    /// `sum` 0 and the percpu kptr `pc` 8, the value BTF of `cgrp`.
    #[repr(C)]
    struct Elem {
        sum: i64,
        pc: PercpuKptr<ValT>,
    }

    static CGRP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGRP_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC)
            .value::<Elem>();

    #[inline(always)]
    fn dfl_cgrp(task: &kernel::TaskStruct) -> Option<&kernel::Cgroup> {
        let cgroups = rcu_pointer::<kernel::CssSet>(task.cgroups);
        Some(rcu_pointer::<kernel::Cgroup>(cgroups.dfl_cgrp).get())
    }

    #[inline(never)]
    fn test_cgrp_local_storage_1(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        val_t_id: u64,
    ) -> u64 {
        let cgrp = &raw const CGRP;
        let task = bpf_get_current_task_btf();
        let e = bpf_cgrp_storage_get(cgrp, dfl_cgrp(task), ptr::null_mut(), 1);
        if e.is_null() {
            return 0;
        }
        let Some(p) = bpf_percpu_obj_new(val_t_id) else {
            return 0;
        };
        let p = bpf_kptr_xchg(member!(e, Elem, pc), Some(p.cast()));
        if let Some(p) = p {
            bpf_percpu_obj_drop(p.cast());
        }
        0
    }

    #[inline(never)]
    fn test_cgrp_local_storage_2(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let cgrp = &raw const CGRP;
        let task = bpf_get_current_task_btf();
        let e = bpf_cgrp_storage_get(cgrp, dfl_cgrp(task), ptr::null_mut(), 0);
        if e.is_null() {
            return 0;
        }
        let p = load_kptr(e, 8);
        if p.is_null() {
            return 0;
        }
        let v = bpf_per_cpu_ptr(p, 0);
        if v.is_null() {
            return 0;
        }
        store64(v, 8, 1);
        store64(v, 16, 2);
        0
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn test_cgrp_local_storage_3(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid_tgid: u64,
        my_pid: &i32,
        nr_cpus: i32,
        cpu0_field_d: &mut i32,
        sum_field_c: &mut i32,
    ) -> u64 {
        let cgrp = &raw const CGRP;
        if pid_tgid >> 32 != i64::from(*my_pid).cast_unsigned() {
            return 0;
        }
        let task = bpf_get_current_task_btf();
        let e = bpf_cgrp_storage_get(cgrp, dfl_cgrp(task), ptr::null_mut(), 0);
        if e.is_null() {
            return 0;
        }
        let p = load_kptr(e, 8);
        if p.is_null() {
            return 0;
        }
        bpf_for!(i in 0, nr_cpus => {
            let v = bpf_per_cpu_ptr(p, u64::from(i.cast_unsigned()));
            if !v.is_null() {
                if i == 0 {
                    *cpu0_field_d = low32(load64(v, 16)).cast_signed();
                }
                *sum_field_c = sum_field_c.wrapping_add(low32(load64(v, 8)).cast_signed());
            }
        });
        0
    }

    pending!(
        test_cgrp_local_storage_1,
        test_cgrp_local_storage_2,
        test_cgrp_local_storage_3,
        => [LinuxSafe, XDP]
    );
};

/// `progs/task_ls_uptr.c:22` to `:61`, `on_enter`: a `tp_btf/sys_enter`
/// program that, for the task of the `.bss` `target_pid`, looks up the task
/// storage `datamap` (24-byte `struct value_type`: the `__uptr` `udata` 0,
/// the `__kptr` `cgrp` 8, `nested.udata` 16) of
/// `bpf_task_from_pid(parent_pid)`, returns `cgrp->level` (256 of `struct
/// cgroup`) of the cgroup it exchanges out of `cgrp`, and otherwise stores
/// `MAGIC_VALUE + a + b` (`0xabcd1234`; `a` 0, `b` 4, `result` 8,
/// `nested_result` 12 of `struct user_data`) into `result` of `udata` where it
/// stands 0, and `result` into `nested_result` of `nested.udata`.
/// `prog_tests/task_local_storage.c` states `ASSERT_OK_PTR(skel,
/// "skel_open_and_load")` on `task_ls_uptr__open_and_load()`: the kernel loads
/// the program.
const _: () = {
    /// `struct user_data` (`uptr_test_common.h`, 16 bytes): `a` 0, `b` 4,
    /// `result` 8, `nested_result` 12.
    #[repr(C)]
    struct UserData {
        a: i32,
        b: i32,
        result: i32,
        nested_result: i32,
    }

    /// `struct nested_udata` (`uptr_test_common.h`, 8 bytes): the uptr
    /// `udata` 0.
    #[repr(C)]
    struct NestedUdata {
        udata: Uptr<UserData>,
    }

    /// `struct value_type` (`uptr_test_common.h`, 24 bytes): the uptr `udata`
    /// 0, the referenced kptr `cgrp` 8 and `nested` 16, the value BTF of
    /// `datamap`.
    #[repr(C)]
    struct ValueType {
        udata: Uptr<UserData>,
        cgrp: Kptr<kernel::Cgroup>,
        nested: NestedUdata,
    }

    static DATAMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 24, 0, BPF_F_NO_PREALLOC)
            .value::<ValueType>();

    #[inline(never)]
    fn on_enter(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        target_pid: &i32,
        parent_pid: &i32,
    ) -> u64 {
        let datamap = &raw const DATAMAP;
        let task = bpf_get_current_task_btf();
        if task.pid != *target_pid {
            return 0;
        }
        let Some(data_task) =
            bpf_task_from_pid(i64::from(*parent_pid).cast_unsigned())
        else {
            return 0;
        };
        let ptr = bpf_task_storage_get(datamap, &data_task, ptr::null_mut(), 0);
        bpf_task_release(data_task);
        if ptr.is_null() {
            return 0;
        }
        let cgrp = bpf_kptr_xchg(member!(ptr, ValueType, cgrp), None);
        if let Some(cgrp) = cgrp {
            let lvl = low32(load32(cgrp.as_ptr().cast(), 216)).cast_signed();
            bpf_cgroup_release(cgrp);
            return i64::from(lvl).cast_unsigned();
        }
        let udata = load_kptr(ptr, 0);
        if udata.is_null() || load32(udata, 8) != 0 {
            return 0;
        }
        let result = 0xabcd_1234_u32
            .wrapping_add(low32(load32(udata, 0)))
            .wrapping_add(low32(load32(udata, 4)));
        store32(udata, 8, u64::from(result));
        let udata = load_kptr(ptr, 16);
        if !udata.is_null() && load32(udata, 12) == 0 {
            store32(udata, 12, load32(udata, 8));
        }
        0
    }

    pending!(on_enter => [LinuxSafe, XDP]);
};

/// `progs/uptr_update_failure.c:16` to `:40`, `not_used`: a `syscall`
/// program that, under the lock (8) of the task storage `datamap` (16-byte
/// `struct value_lock_type`, the `__uptr` `udata` 0) of the current task,
/// stores `MAGIC_VALUE + a + b` into `result` of a non-null `udata`.
/// `prog_tests/task_local_storage.c` states `ASSERT_OK_PTR(skel,
/// "skel_open_and_load")` on `uptr_update_failure__open_and_load()`: the
/// kernel loads the program.
const _: () = {
    static DATAMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC);

    #[inline(never)]
    fn not_used(_context: &Syscall<BPF_PROG_TYPE_SYSCALL>) -> u64 {
        sleepable();
        let datamap = &raw const DATAMAP;
        let task = bpf_get_current_task_btf();
        let ptr = bpf_task_storage_get(datamap, task, ptr::null_mut(), 0);
        if ptr.is_null() {
            return 0;
        }
        bpf_spin_lock(ptr.wrapping_add(8));
        let udata = load_kptr(ptr, 0);
        if udata.is_null() {
            bpf_spin_unlock(ptr.wrapping_add(8));
            return 0;
        }
        let result = 0xabcd_1234_u32
            .wrapping_add(low32(load32(udata, 0)))
            .wrapping_add(low32(load32(udata, 4)));
        store32(udata, 8, u64::from(result));
        bpf_spin_unlock(ptr.wrapping_add(8));
        0
    }

    pending!(not_used => [LinuxSafe, XDP]);
};

/// `progs/local_storage.c:58` to `:213`, the inode, socket and task storages
/// of the 16-byte `struct local_storage` (`exec_inode` 0, `value` 8):
/// `unlink_hook` (`lsm/inode_unlink`) returns 0 for a pid other than
/// `monitored_pid`, sets `task_storage_result` to -1, takes the storage of
/// `task_storage_map` for `bpf_get_current_task_btf()` (non-null for the
/// kernel), compares its `exec_inode` with `victim->d_inode` (`struct
/// dentry`), takes the storage of `task_storage_map2` with
/// `BPF_LOCAL_STORAGE_GET_F_CREATE` (1), returns 0 at null, at a nonzero
/// `value` and where either `bpf_task_storage_delete` fails, and otherwise
/// clears `task_storage_result` and returns `-EPERM` for an executable that
/// unlinks itself and 0 otherwise; `inode_rename` (`lsm.s/inode_rename`)
/// creates the inode storage of `new_dentry->d_inode` (null or an inode),
/// takes that of `old_dentry->d_inode`, returns 0 at null, sets
/// `inode_storage_result` to -1 where `value` differs from
/// `DUMMY_STORAGE_VALUE` (`0xdeadbeef`) and to 0 where
/// `bpf_inode_storage_delete` succeeds; `socket_bind` (`lsm.s/socket_bind`)
/// returns 0 for another pid or a null `sock->sk` (`struct socket`),
/// takes the storage of `sk_storage_map`, sets `sk_storage_result` to -1,
/// returns 0 where `value` differs from the dummy, creates the storage of
/// `sk_storage_map2`, deletes both and clears the result; `socket_post_create`
/// (`lsm.s/socket_post_create`) creates the storage of `sk_storage_map` and
/// stores the dummy into `value`; `exec` (`lsm.s/bprm_committed_creds`, a
/// `void` hook) creates the task storage, stores `bprm->file->f_inode`
/// (`struct linux_binprm`, `struct file`) into `exec_inode`, creates the inode
/// storage of that inode and stores the dummy into `value`. Each field load
/// reaches its field by name, a probe load; the hooks return inside their
/// `[-4095, 0]`. `unlink_hook` takes the 2 arguments of `inode_unlink` and
/// the return slot as its context (`victim` at 8), `socket_bind` the 3
/// arguments of `socket_bind` and the return slot (`sock` at 0), `exec` the
/// one argument of `bprm_committed_creds`, and `inode_rename` takes
/// the 5 arguments of `inode_rename(struct inode *old_dir, struct dentry
/// *old_dentry, struct inode *new_dir, struct dentry *new_dentry, unsigned
/// int flags)` and the return slot as its context (`old_dentry` at 8,
/// `new_dentry` at 24), and `socket_post_create` the 5 arguments of
/// `socket_post_create` and the return slot (`sock` at 0).
/// `prog_tests/test_local_storage.c` states `ASSERT_OK_PTR(skel,
/// "skel_load")` on `local_storage__open_and_load`: the kernel loads the
/// five programs.
const _: () = {
    static INODE_STORAGE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_INODE_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC);
    static SK_STORAGE_MAP: BpfMap = BpfMap::new(
        BPF_MAP_TYPE_SK_STORAGE,
        4,
        16,
        0,
        BPF_F_NO_PREALLOC | BPF_F_CLONE,
    );
    static SK_STORAGE_MAP2: BpfMap = BpfMap::new(
        BPF_MAP_TYPE_SK_STORAGE,
        4,
        16,
        0,
        BPF_F_NO_PREALLOC | BPF_F_CLONE,
    );
    static TASK_STORAGE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC);
    static TASK_STORAGE_MAP2: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC);

    #[repr(C)]
    struct Maps {
        inode_storage_map: *const BpfMap,
        sk_storage_map: *const BpfMap,
        sk_storage_map2: *const BpfMap,
        task_storage_map: *const BpfMap,
        task_storage_map2: *const BpfMap,
    }

    #[repr(C)]
    struct Bss {
        monitored_pid: u32,
        inode_storage_result: i32,
        sk_storage_result: i32,
        task_storage_result: i32,
    }

    /// A load of `size` bytes at `base + off` through a BTF pointer, the
    /// probe load the kernel translates it to.
    #[inline(always)]
    fn btf_load<T>(base: *const T, off: usize, size: u32) -> u64 {
        let mut value: u64 = 0;
        bpf_probe_read_kernel(
            (&raw mut value).cast(),
            u64::from(size),
            field_of(base, off),
        );
        value
    }

    #[inline(always)]
    fn btf_pointer(value: u64) -> *const u8 {
        ptr::with_exposed_provenance(offset(value))
    }

    #[inline(never)]
    fn unlink_hook(
        context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::InodeUnlink,
        >,
        bss: &mut Bss,
        pid_tgid: u64,
    ) -> u64 {
        let victim = trusted_argument::<kernel::Dentry>(
            ptr::from_ref(context).cast::<u8>(),
            1,
        )
        .as_ptr();
        let maps = &Maps {
            inode_storage_map: &raw const INODE_STORAGE_MAP,
            sk_storage_map: &raw const SK_STORAGE_MAP,
            sk_storage_map2: &raw const SK_STORAGE_MAP2,
            task_storage_map: &raw const TASK_STORAGE_MAP,
            task_storage_map2: &raw const TASK_STORAGE_MAP2,
        };
        let pid = low32(pid_tgid >> 32);
        if pid != bss.monitored_pid {
            return bounded(0, -4095, 0);
        }
        let task = bpf_get_current_task_btf();
        bss.task_storage_result = -1;
        let storage = bpf_task_storage_get(
            maps.task_storage_map,
            task,
            ptr::null_mut(),
            0,
        );
        if storage.is_null() {
            return bounded(0, -4095, 0);
        }
        let is_self_unlink =
            load64(storage, 0) == btf_load(victim, field!(Dentry, d_inode), 8);
        let storage = bpf_task_storage_get(
            maps.task_storage_map2,
            task,
            ptr::null_mut(),
            1,
        );
        if storage.is_null() || load32(storage, 8) != 0 {
            return bounded(0, -4095, 0);
        }
        if bpf_task_storage_delete(maps.task_storage_map2, task).cast_signed()
            != 0
        {
            return bounded(0, -4095, 0);
        }
        if bpf_task_storage_delete(maps.task_storage_map, task).cast_signed()
            != 0
        {
            return bounded(0, -4095, 0);
        }
        bss.task_storage_result = 0;
        let ret: i64 = if is_self_unlink { -1 } else { 0 };
        bounded(ret.cast_unsigned(), -4095, 0)
    }

    #[inline(never)]
    fn inode_rename(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::InodeRename,
        >,
        bss: &mut Bss,
    ) -> u64 {
        sleepable();
        let context = ptr::from_ref(context).cast::<u8>();
        let old_dentry =
            trusted_argument::<kernel::Dentry>(context, 1).as_ptr();
        let new_dentry =
            trusted_argument::<kernel::Dentry>(context, 3).as_ptr();
        let maps = &Maps {
            inode_storage_map: &raw const INODE_STORAGE_MAP,
            sk_storage_map: &raw const SK_STORAGE_MAP,
            sk_storage_map2: &raw const SK_STORAGE_MAP2,
            task_storage_map: &raw const TASK_STORAGE_MAP,
            task_storage_map2: &raw const TASK_STORAGE_MAP2,
        };
        bpf_inode_storage_get(
            maps.inode_storage_map,
            btf_pointer(btf_load(new_dentry, field!(Dentry, d_inode), 8)),
            ptr::null_mut(),
            1,
        );
        let storage = bpf_inode_storage_get(
            maps.inode_storage_map,
            btf_pointer(btf_load(old_dentry, field!(Dentry, d_inode), 8)),
            ptr::null_mut(),
            0,
        );
        if storage.is_null() {
            return bounded(0, -4095, 0);
        }
        if load32(storage, 8) != 0xdeadbeef {
            bss.inode_storage_result = -1;
        }
        let err = bpf_inode_storage_delete(
            maps.inode_storage_map,
            btf_pointer(btf_load(old_dentry, field!(Dentry, d_inode), 8)),
        )
        .cast_signed();
        if err == 0 {
            bss.inode_storage_result = 0;
        }
        bounded(0, -4095, 0)
    }

    #[inline(never)]
    fn socket_bind(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::SocketBind,
        >,
        bss: &mut Bss,
        pid_tgid: u64,
    ) -> u64 {
        let sock = trusted_argument::<kernel::Socket>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr();
        let maps = &Maps {
            inode_storage_map: &raw const INODE_STORAGE_MAP,
            sk_storage_map: &raw const SK_STORAGE_MAP,
            sk_storage_map2: &raw const SK_STORAGE_MAP2,
            task_storage_map: &raw const TASK_STORAGE_MAP,
            task_storage_map2: &raw const TASK_STORAGE_MAP2,
        };
        let pid = low32(pid_tgid >> 32);
        let sk = btf_pointer(btf_load(sock, field!(Socket, sk), 8));
        if pid != bss.monitored_pid || sk.is_null() {
            return bounded(0, -4095, 0);
        }
        let storage = bpf_sk_storage_get(
            maps.sk_storage_map,
            sk.cast(),
            ptr::null_mut(),
            0,
        );
        if storage.is_null() {
            return bounded(0, -4095, 0);
        }
        bss.sk_storage_result = -1;
        if load32(storage, 8) != 0xdeadbeef {
            return bounded(0, -4095, 0);
        }
        let storage = bpf_sk_storage_get(
            maps.sk_storage_map2,
            sk.cast(),
            ptr::null_mut(),
            1,
        );
        if storage.is_null() {
            return bounded(0, -4095, 0);
        }
        if bpf_sk_storage_delete(maps.sk_storage_map2, sk.cast()).cast_signed()
            != 0
        {
            return bounded(0, -4095, 0);
        }
        if bpf_sk_storage_delete(maps.sk_storage_map, sk.cast()).cast_signed()
            != 0
        {
            return bounded(0, -4095, 0);
        }
        bss.sk_storage_result = 0;
        bounded(0, -4095, 0)
    }

    #[inline(never)]
    fn socket_post_create(
        context: &BpfRawTracepointArgs<
            6,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::SocketPostCreate,
        >,
        bss: &Bss,
        pid_tgid: u64,
    ) -> u64 {
        let sock = trusted_argument::<kernel::Socket>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr();
        let maps = &Maps {
            inode_storage_map: &raw const INODE_STORAGE_MAP,
            sk_storage_map: &raw const SK_STORAGE_MAP,
            sk_storage_map2: &raw const SK_STORAGE_MAP2,
            task_storage_map: &raw const TASK_STORAGE_MAP,
            task_storage_map2: &raw const TASK_STORAGE_MAP2,
        };
        let pid = low32(pid_tgid >> 32);
        let sk = btf_pointer(btf_load(sock, field!(Socket, sk), 8));
        if pid != bss.monitored_pid || sk.is_null() {
            return bounded(0, -4095, 0);
        }
        let storage = bpf_sk_storage_get(
            maps.sk_storage_map,
            sk.cast(),
            ptr::null_mut(),
            1,
        );
        if storage.is_null() {
            return bounded(0, -4095, 0);
        }
        store32(storage, 8, 0xdeadbeef);
        bounded(0, -4095, 0)
    }

    #[inline(never)]
    fn exec(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::BprmCommittedCreds,
        >,
        bss: &Bss,
        pid_tgid: u64,
    ) -> u64 {
        sleepable();
        let bprm = trusted_argument::<kernel::LinuxBinprm>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr();
        let maps = &Maps {
            inode_storage_map: &raw const INODE_STORAGE_MAP,
            sk_storage_map: &raw const SK_STORAGE_MAP,
            sk_storage_map2: &raw const SK_STORAGE_MAP2,
            task_storage_map: &raw const TASK_STORAGE_MAP,
            task_storage_map2: &raw const TASK_STORAGE_MAP2,
        };
        let pid = low32(pid_tgid >> 32);
        if pid != bss.monitored_pid {
            return 0;
        }
        let storage = bpf_task_storage_get(
            maps.task_storage_map,
            bpf_get_current_task_btf(),
            ptr::null_mut(),
            1,
        );
        if !storage.is_null() {
            let file = kernel_pointer::<kernel::File>(btf_load(
                bprm,
                field!(LinuxBinprm, file),
                8,
            ));
            store64(storage, 0, btf_load(file, field!(File, f_inode), 8));
        }
        let file = kernel_pointer::<kernel::File>(btf_load(
            bprm,
            field!(LinuxBinprm, file),
            8,
        ));
        let storage = bpf_inode_storage_get(
            maps.inode_storage_map,
            btf_pointer(btf_load(file, field!(File, f_inode), 8)),
            ptr::null_mut(),
            1,
        );
        if storage.is_null() {
            return 0;
        }
        store32(storage, 8, 0xdeadbeef);
        0
    }

    pending!(
        unlink_hook,
        inode_rename,
        socket_bind,
        socket_post_create,
        exec,
        => [LinuxSafe, XDP]
    );
};

/// `progs/task_local_storage.c:21` to `:69`,
/// `progs/task_local_storage_exit_creds.c:19`, `progs/task_ls_recursion.c:28`
/// to `:80` and `progs/task_storage_nodeadlock.c:20`, the task storages of
/// `long` and `int` values: `on_enter` and `on_exit` (`tp_btf/sys_enter`,
/// `tp_btf/sys_exit`) return 0 for a task whose `pid` differs from
/// `target_pid`, create the storage of `enter_id` for
/// `bpf_get_current_task_btf()` with `BPF_LOCAL_STORAGE_GET_F_CREATE` (1),
/// and past its null check add 1 to `enter_cnt` (`__sync_fetch_and_add`) and
/// store `MAGIC_VALUE + enter_cnt` (`0xabcd1234`), or add 1 to `exit_cnt`
/// and add 1 to `mismatch_cnt` where the storage differs from `MAGIC_VALUE +
/// exit_cnt`; `fexit_update` (`fexit/bpf_local_storage_update`) stores
/// `PTR_ERR(ret)` into `update_err` where the returned pointer is an error
/// value (at `-MAX_ERRNO`, -4095, and above as an unsigned number) for that
/// task; `trace_exit_creds` (`fentry/exit_creds`) creates the storage of
/// `task_storage` for its `task` argument (`PTR_TO_BTF_ID` without
/// `PTR_TRUSTED`, the raw pointer of an `fentry` program, which the helper
/// takes) and adds 1 to `valid_ptr_count` or `null_ptr_count` and to
/// `run_count`; `on_update`
/// (`fentry/bpf_local_storage_update`) and `on_enter` of the recursion
/// object return 0 where `test_pid` stands 0 or differs from the `pid` of
/// the task, then create the storages of `map_a` and `map_b`: `on_update`
/// adds 1 to each, deleting the storage of `map_a` and adding 1 to
/// `nr_del_errs` at `-EBUSY` (-16), and `on_enter` stores 200 and 100 into
/// them where they stand zero; `socket_post_create`
/// (`lsm.s/socket_post_create`) returns 0 without `CONFIG_PREEMPTION` (set
/// on this kernel), creates the storage of `task_storage` from the frame
/// `zero`, adds 1 to `nr_get_errs` at null, deletes it and adds 1 to
/// `nr_del_errs` at `-EDEADLK` (-35) or `-ETIMEDOUT` (-110). Each returns 0.
/// `prog_tests/task_local_storage.c` states `ASSERT_OK_PTR(skel,
/// "skel_open_and_load")` on `task_local_storage__open_and_load`,
/// `task_local_storage_exit_creds__open_and_load` and
/// `task_ls_recursion__open_and_load`, and `ASSERT_OK_PTR(skel,
/// "open_and_load")` on `task_storage_nodeadlock__open_and_load`: the kernel
/// loads the seven programs. `fexit_update` takes the 5 arguments of
/// `bpf_local_storage_update(void *owner, struct bpf_local_storage_map
/// *smap, void *value, u64 map_flags, bool swap_uptrs)` and the returned
/// `struct bpf_local_storage_data *` at 40 as its context, and the
/// `socket_post_create` of `task_storage_nodeadlock.c` the 5 arguments of
/// its hook and the return slot, a context it leaves unread.
const _: () = {
    static MAP_A: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC);
    static MAP_B: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC);
    static ENTER_ID: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC);
    static TASK_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC);

    use core::sync::atomic::{AtomicI32, Ordering::Relaxed};

    const CONFIG_PREEMPTION: bool = true;

    #[inline(always)]
    fn sync_add(global: &mut i32, value: i32) {
        // SAFETY: the atomic adds to the 4 bytes of the global.
        unsafe { AtomicI32::from_ptr(ptr::from_mut(global)) }
            .fetch_add(value, Relaxed);
    }

    #[inline(never)]
    fn on_enter(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        _regs: *const u8,
        _id: i64,
        target_pid: &i32,
        enter_cnt: &mut i32,
    ) -> u64 {
        let enter_id = &raw const ENTER_ID;
        let task = bpf_get_current_task_btf();
        if task.pid != *target_pid {
            return 0;
        }
        let ptr = bpf_task_storage_get(enter_id, task, ptr::null_mut(), 1);
        if ptr.is_null() {
            return 0;
        }
        sync_add(enter_cnt, 1);
        store64(
            ptr,
            0,
            0xabcd1234_i64
                .wrapping_add(i64::from(*enter_cnt))
                .cast_unsigned(),
        );
        0
    }

    #[inline(never)]
    fn on_exit(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        _regs: *const u8,
        _id: i64,
        target_pid: &i32,
        exit_cnt: &mut i32,
        mismatch_cnt: &mut i32,
    ) -> u64 {
        let enter_id = &raw const ENTER_ID;
        let task = bpf_get_current_task_btf();
        if task.pid != *target_pid {
            return 0;
        }
        let ptr = bpf_task_storage_get(enter_id, task, ptr::null_mut(), 1);
        if ptr.is_null() {
            return 0;
        }
        sync_add(exit_cnt, 1);
        if load64(ptr, 0).cast_signed()
            != 0xabcd1234_i64.wrapping_add(i64::from(*exit_cnt))
        {
            sync_add(mismatch_cnt, 1);
        }
        0
    }

    #[inline(never)]
    fn fexit_update(
        context: &BpfRawTracepointArgs<
            6,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        target_pid: &i32,
        update_err: &mut i64,
    ) -> u64 {
        let ret: *const u8 = ptr::with_exposed_provenance(offset(load64(
            ptr::from_ref(context).cast::<u8>(),
            40,
        )));
        let task = bpf_get_current_task_btf();
        if task.pid != *target_pid {
            return 0;
        }
        if address(ret) >= (-4095_i64).cast_unsigned() {
            *update_err = address(ret).cast_signed();
        }
        0
    }

    pending!(fexit_update => [LinuxSafe, XDP]);
    pending!(
        on_enter,
        on_exit,
        => [LinuxSafe, XDP]
    );

    #[inline(never)]
    fn trace_exit_creds(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        run_count: &mut i32,
        valid_ptr_count: &mut i32,
        null_ptr_count: &mut i32,
    ) -> u64 {
        let task = kernel_pointer::<kernel::TaskStruct>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let task_storage = &raw const TASK_STORAGE;
        let ptr = bpf_task_storage_get(
            task_storage,
            kernel_object(task),
            ptr::null_mut(),
            1,
        );
        if ptr.is_null() {
            sync_add(null_ptr_count, 1);
        } else {
            sync_add(valid_ptr_count, 1);
        }
        sync_add(run_count, 1);
        0
    }

    pending!(trace_exit_creds => [LinuxSafe, XDP]);

    const _: () = {
        #[inline(never)]
        fn on_update(
            _context: &BpfRawTracepointArgs<
                5,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY,
            >,
            test_pid: &i32,
            nr_del_errs: &mut i32,
        ) -> u64 {
            let map_a = &raw const MAP_A;
            let map_b = &raw const MAP_B;
            let task = bpf_get_current_task_btf();
            if *test_pid == 0 || task.pid != *test_pid {
                return 0;
            }
            let ptr = bpf_task_storage_get(map_a, task, ptr::null_mut(), 1);
            if !ptr.is_null() {
                store64(ptr, 0, load64(ptr, 0).wrapping_add(1));
                let err =
                    low32(bpf_task_storage_delete(map_a, task)).cast_signed();
                if err == -16 {
                    *nr_del_errs = nr_del_errs.wrapping_add(1);
                }
            }
            let ptr = bpf_task_storage_get(map_b, task, ptr::null_mut(), 1);
            if !ptr.is_null() {
                store64(ptr, 0, load64(ptr, 0).wrapping_add(1));
            }
            0
        }

        #[inline(never)]
        fn on_enter(
            _context: &BpfRawTracepointArgs<
                2,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_RAW_TP,
            >,
            _regs: *const u8,
            _id: i64,
            test_pid: &i32,
        ) -> u64 {
            let map_a = &raw const MAP_A;
            let map_b = &raw const MAP_B;
            let task = bpf_get_current_task_btf();
            if *test_pid == 0 || task.pid != *test_pid {
                return 0;
            }
            let ptr = bpf_task_storage_get(map_a, task, ptr::null_mut(), 1);
            if !ptr.is_null() && load64(ptr, 0) == 0 {
                store64(ptr, 0, 200);
            }
            let ptr = bpf_task_storage_get(map_b, task, ptr::null_mut(), 1);
            if !ptr.is_null() && load64(ptr, 0) == 0 {
                store64(ptr, 0, 100);
            }
            0
        }

        pending!(on_update, on_enter => [LinuxSafe, XDP]);
    };

    #[inline(never)]
    fn socket_post_create(
        _ctx: &BpfRawTracepointArgs<
            6,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::SocketPostCreate,
        >,
        nr_get_errs: &mut i32,
        nr_del_errs: &mut i32,
    ) -> u64 {
        let task_storage = &raw const TASK_STORAGE;
        let mut zero: i32 = 0;
        if !CONFIG_PREEMPTION {
            return bounded(0, -4095, 0);
        }
        let task = bpf_get_current_task_btf();
        let value =
            bpf_task_storage_get(task_storage, task, (&raw mut zero).cast(), 1);
        if value.is_null() {
            sync_add(nr_get_errs, 1);
        }
        let ret = low32(
            bpf_task_storage_delete(task_storage, bpf_get_current_task_btf())
                .cast_signed()
                .cast_unsigned(),
        )
        .cast_signed();
        if ret == -35 || ret == -110 {
            sync_add(nr_del_errs, 1);
        }
        bounded(0, -4095, 0)
    }

    pending!(socket_post_create => [LinuxSafe, XDP]);
};

/// `progs/cgrp_ls_attach_cgroup.c:21` to `:100`,
/// `progs/cgrp_ls_recursion.c:28` to `:94` and `progs/cgrp_ls_tp_btf.c:27`
/// to `:126`, the cgroup storages: `set_cookie` (`cgroup/connect6`) returns
/// 1 unless `family` and `user_family` (28, 0 of the 72-byte `struct
/// bpf_sock_addr`) are `AF_INET6` (10), `ctx->sk` (64) stands non-null and
/// `bpf_skc_to_tcp_sock` answers a socket, then creates the 16-byte `struct
/// socket_cookie` of `socket_cookies` (`BPF_MAP_TYPE_CGRP_STORAGE`) for the
/// cgroup at `sk_cgrp_data.cgroup` of the socket (`struct sock`, reached
/// through `inet_conn.icsk_inet.sk` of `struct tcp_sock`), stores 0xF into
/// `cookie_value` (8) and the socket cookie into `cookie_key` (0);
/// `update_cookie_sockops` (`sockops`) does so for `family` 10 and `op` (20, 0
/// of the 224-byte `struct bpf_sock_ops`) `BPF_SOCK_OPS_TCP_CONNECT_CB` (3),
/// `sk` at 184, without creating the storage, and ors `local_port << 8` (68)
/// into `cookie_value` where the key matches; `update_cookie_tracing`
/// (`fexit/inet_stream_connect`) returns 0 where `uaddr->sa_family` differs
/// from 10, and ors 0xF0 into the storage of the cgroup of `sock->sk`
/// (`struct socket`) where its key equals the cookie of that socket; each
/// returns 1, 1 and 0. `update_cookie_tracing` takes the 4 arguments of
/// `inet_stream_connect` and its `int` return slot as its context. The
/// recursion and `tp_btf` objects take the cgroup `bpf_task_get_cgroup1(task,
/// target_hid)` acquires (released past use, returning 0 at null) where the
/// global `is_cgroup1` holds, and `task->cgroups->dfl_cgrp` (`struct
/// task_struct`, `struct css_set`) otherwise; `on_update`
/// (`fentry/bpf_local_storage_update`) adds 1 to the `long` storages of `map_a`
/// and `map_b`, and `on_enter` (`tp_btf/sys_enter`) stores 200 and 100 into
/// them, creating each; the `tp_btf` object's `on_enter`, for the task of
/// `target_pid`, creates the storage of `map_a`, deletes it, returns where a
/// plain lookup still answers it, creates it again, adds 1 to `enter_cnt` and
/// stores `MAGIC_VALUE + enter_cnt` (`0xabcd1234`), and its `on_exit` adds 1 to
/// `exit_cnt` and to `mismatch_cnt` where the storage differs from
/// `MAGIC_VALUE + exit_cnt`. `prog_tests/cgrp_local_storage.c` states
/// `ASSERT_OK_PTR(skel, ...)` on `cgrp_ls_attach_cgroup__open_and_load`,
/// `cgrp_ls_recursion__open_and_load` and `cgrp_ls_tp_btf__open_and_load`:
/// the kernel loads the seven programs.
const _: () = {
    static SOCKET_COOKIES: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGRP_STORAGE, 4, 16, 0, BPF_F_NO_PREALLOC);
    static MAP_A: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGRP_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC);
    static MAP_B: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_CGRP_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC);

    use core::sync::atomic::{AtomicI32, Ordering::Relaxed};

    #[inline(always)]
    fn btf_load<T>(base: *const T, off: usize, size: u32) -> u64 {
        let mut value: u64 = 0;
        bpf_probe_read_kernel(
            (&raw mut value).cast(),
            u64::from(size),
            field_of(base, off),
        );
        value
    }

    #[inline(always)]
    fn btf_pointer(value: u64) -> *mut u8 {
        ptr::with_exposed_provenance_mut(offset(value))
    }

    #[inline(always)]
    fn sync_add(global: &mut i32, value: i32) {
        // SAFETY: the atomic adds to the 4 bytes of the global.
        unsafe { AtomicI32::from_ptr(ptr::from_mut(global)) }
            .fetch_add(value, Relaxed);
    }

    #[inline(never)]
    fn set_cookie(
        ctx: &BpfSockAddr<
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            BPF_CGROUP_INET6_CONNECT,
        >,
    ) -> u64 {
        let socket_cookies = &raw const SOCKET_COOKIES;
        let context = ptr::from_ref(ctx).cast::<u8>();
        if load32(context, 28) != 10 || load32(context, 0) != 10 {
            return bounded(1, 0, 1);
        }
        let sk = kernel_pointer::<Socket>(load64(context, 64));
        if sk.is_null() {
            return bounded(1, 0, 1);
        }
        let tcp_sk = bpf_skc_to_tcp_sock(sk.cast());
        if tcp_sk.is_null() {
            return bounded(1, 0, 1);
        }
        let p = bpf_cgrp_storage_get(
            socket_cookies,
            nullable_object(kernel_pointer::<kernel::Cgroup>(btf_load(
                tcp_sk.cast::<kernel::TcpSock>(),
                field!(TcpSock, inet_conn.icsk_inet.sk.sk_cgrp_data.cgroup),
                8,
            ))),
            ptr::null_mut(),
            1,
        );
        if p.is_null() {
            return bounded(1, 0, 1);
        }
        store64(p, 8, 0xF);
        store64(p, 0, bpf_get_socket_cookie(context));
        bounded(1, 0, 1)
    }

    #[inline(never)]
    fn update_cookie_sockops(
        ctx: &BpfSockOps<BPF_PROG_TYPE_SOCK_OPS, BPF_CGROUP_SOCK_OPS>,
    ) -> u64 {
        let socket_cookies = &raw const SOCKET_COOKIES;
        let context = ptr::from_ref(ctx).cast::<u8>();
        if load32(context, 20) != 10 || load32(context, 0) != 3 {
            return 1;
        }
        let sk = kernel_pointer::<Socket>(load64(context, 184));
        if sk.is_null() {
            return 1;
        }
        let tcp_sk = bpf_skc_to_tcp_sock(sk.cast());
        if tcp_sk.is_null() {
            return 1;
        }
        let p = bpf_cgrp_storage_get(
            socket_cookies,
            nullable_object(kernel_pointer::<kernel::Cgroup>(btf_load(
                tcp_sk.cast::<kernel::TcpSock>(),
                field!(TcpSock, inet_conn.icsk_inet.sk.sk_cgrp_data.cgroup),
                8,
            ))),
            ptr::null_mut(),
            0,
        );
        if p.is_null() {
            return 1;
        }
        if load64(p, 0) != bpf_get_socket_cookie(context) {
            return 1;
        }
        store64(p, 8, load64(p, 8) | (load32(context, 68) << 8));
        1
    }

    #[inline(never)]
    fn update_cookie_tracing(
        context: &BpfRawTracepointArgs<
            5,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
    ) -> u64 {
        let socket_cookies = &raw const SOCKET_COOKIES;
        let context = ptr::from_ref(context).cast::<u8>();
        let sock = kernel_pointer::<kernel::Socket>(load64(context, 0));
        let uaddr = kernel_pointer::<kernel::Sockaddr>(load64(context, 8));
        if btf_member::<_, u16>(uaddr, field!(Sockaddr, sa_family)) != 10 {
            return 0;
        }
        let sk: *const kernel::Sock = btf_member(sock, field!(Socket, sk));
        let cgroup: *const kernel::Cgroup =
            btf_member(sk, field!(Sock, sk_cgrp_data.cgroup));
        let p = bpf_cgrp_storage_get(
            socket_cookies,
            nullable_object(cgroup),
            ptr::null_mut(),
            0,
        );
        if p.is_null() {
            return 0;
        }
        let sk: *const kernel::Sock = btf_member(sock, field!(Socket, sk));
        if load64(p, 0) != bpf_get_socket_cookie(sk.cast()) {
            return 0;
        }
        store64(p, 8, load64(p, 8) | 0xF0);
        0
    }

    pending!(
        set_cookie,
        update_cookie_sockops,
        update_cookie_tracing,
        => [LinuxSafe, XDP]
    );

    const _: () = {
        #[inline(always)]
        fn __on_update(cgrp: &kernel::Cgroup) {
            let ptr = bpf_cgrp_storage_get(
                &raw const MAP_A,
                Some(cgrp),
                ptr::null_mut(),
                1,
            );
            if !ptr.is_null() {
                store64(ptr, 0, load64(ptr, 0).wrapping_add(1));
            }
            let ptr = bpf_cgrp_storage_get(
                &raw const MAP_B,
                Some(cgrp),
                ptr::null_mut(),
                1,
            );
            if !ptr.is_null() {
                store64(ptr, 0, load64(ptr, 0).wrapping_add(1));
            }
        }

        #[inline(always)]
        fn __on_enter(cgrp: &kernel::Cgroup) {
            let ptr = bpf_cgrp_storage_get(
                &raw const MAP_A,
                Some(cgrp),
                ptr::null_mut(),
                1,
            );
            if !ptr.is_null() {
                store64(ptr, 0, 200);
            }
            let ptr = bpf_cgrp_storage_get(
                &raw const MAP_B,
                Some(cgrp),
                ptr::null_mut(),
                1,
            );
            if !ptr.is_null() {
                store64(ptr, 0, 100);
            }
        }

        #[inline(never)]
        fn on_update(
            _context: &BpfRawTracepointArgs<
                5,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY,
            >,
            target_hid: &i32,
            is_cgroup1: &bool,
        ) -> u64 {
            let task = bpf_get_current_task_btf();
            if *is_cgroup1 {
                let Some(cgrp) = bpf_task_get_cgroup1(
                    task,
                    i64::from(*target_hid).cast_unsigned(),
                ) else {
                    return 0;
                };
                __on_update(&cgrp);
                bpf_cgroup_release(cgrp);
                return 0;
            }
            __on_update(
                rcu_pointer::<kernel::Cgroup>(
                    rcu_pointer::<kernel::CssSet>(task.cgroups).dfl_cgrp,
                )
                .get(),
            );
            0
        }

        #[inline(never)]
        #[allow(clippy::too_many_arguments)]
        fn on_enter(
            _context: &BpfRawTracepointArgs<
                2,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_RAW_TP,
            >,
            target_hid: &i32,
            is_cgroup1: &bool,
        ) -> u64 {
            let task = bpf_get_current_task_btf();
            if *is_cgroup1 {
                let Some(cgrp) = bpf_task_get_cgroup1(
                    task,
                    i64::from(*target_hid).cast_unsigned(),
                ) else {
                    return 0;
                };
                __on_enter(&cgrp);
                bpf_cgroup_release(cgrp);
                return 0;
            }
            __on_enter(
                rcu_pointer::<kernel::Cgroup>(
                    rcu_pointer::<kernel::CssSet>(task.cgroups).dfl_cgrp,
                )
                .get(),
            );
            0
        }

        pending!(on_update, on_enter => [LinuxSafe, XDP]);
    };

    const _: () = {
        #[repr(C)]
        struct Bss {
            target_pid: i32,
            mismatch_cnt: i32,
            enter_cnt: i32,
            exit_cnt: i32,
            target_hid: i32,
            is_cgroup1: bool,
        }

        #[inline(always)]
        fn __on_enter(cgrp: &kernel::Cgroup, bss: &mut Bss) {
            let ptr = bpf_cgrp_storage_get(
                &raw const MAP_A,
                Some(cgrp),
                ptr::null_mut(),
                1,
            );
            if ptr.is_null() {
                return;
            }
            let err =
                low32(bpf_cgrp_storage_delete(&raw const MAP_A, Some(cgrp)));
            if err != 0 {
                return;
            }
            let ptr = bpf_cgrp_storage_get(
                &raw const MAP_A,
                Some(cgrp),
                ptr::null_mut(),
                0,
            );
            if !ptr.is_null() {
                return;
            }
            let ptr = bpf_cgrp_storage_get(
                &raw const MAP_A,
                Some(cgrp),
                ptr::null_mut(),
                1,
            );
            if ptr.is_null() {
                return;
            }
            sync_add(&mut bss.enter_cnt, 1);
            store64(
                ptr,
                0,
                0xabcd1234_i64
                    .wrapping_add(i64::from(bss.enter_cnt))
                    .cast_unsigned(),
            );
        }

        #[inline(always)]
        fn __on_exit(cgrp: &kernel::Cgroup, bss: &mut Bss) {
            let ptr = bpf_cgrp_storage_get(
                &raw const MAP_A,
                Some(cgrp),
                ptr::null_mut(),
                1,
            );
            if ptr.is_null() {
                return;
            }
            sync_add(&mut bss.exit_cnt, 1);
            if load64(ptr, 0).cast_signed()
                != 0xabcd1234_i64.wrapping_add(i64::from(bss.exit_cnt))
            {
                sync_add(&mut bss.mismatch_cnt, 1);
            }
        }

        #[inline(never)]
        fn on_enter(
            _context: &BpfRawTracepointArgs<
                2,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_RAW_TP,
            >,
            bss: &mut Bss,
        ) -> u64 {
            let task = bpf_get_current_task_btf();
            if task.pid != bss.target_pid {
                return 0;
            }
            if bss.is_cgroup1 {
                let Some(cgrp) = bpf_task_get_cgroup1(
                    task,
                    i64::from(bss.target_hid).cast_unsigned(),
                ) else {
                    return 0;
                };
                __on_enter(&cgrp, bss);
                bpf_cgroup_release(cgrp);
                return 0;
            }
            __on_enter(
                rcu_pointer::<kernel::Cgroup>(
                    rcu_pointer::<kernel::CssSet>(task.cgroups).dfl_cgrp,
                )
                .get(),
                bss,
            );
            0
        }

        #[inline(never)]
        fn on_exit(
            _context: &BpfRawTracepointArgs<
                2,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_RAW_TP,
            >,
            bss: &mut Bss,
        ) -> u64 {
            let task = bpf_get_current_task_btf();
            if task.pid != bss.target_pid {
                return 0;
            }
            if bss.is_cgroup1 {
                let Some(cgrp) = bpf_task_get_cgroup1(
                    task,
                    i64::from(bss.target_hid).cast_unsigned(),
                ) else {
                    return 0;
                };
                __on_exit(&cgrp, bss);
                bpf_cgroup_release(cgrp);
                return 0;
            }
            __on_exit(
                rcu_pointer::<kernel::Cgroup>(
                    rcu_pointer::<kernel::CssSet>(task.cgroups).dfl_cgrp,
                )
                .get(),
                bss,
            );
            0
        }

        pending!(on_enter, on_exit => [LinuxSafe, XDP]);
    };
};

/// `progs/sk_storage_omem_uncharge.c:21` to `:53`,
/// `progs/bench_local_storage_create.c:28` to `:72`,
/// `progs/local_storage_rcu_tasks_trace_bench.c:24` to `:67` and
/// `progs/rcu_tasks_trace_gp.c:9`: `bpf_sk_storage_free`
/// (`fexit/bpf_sk_storage_free`) returns 0 where its `sk` differs from the
/// global `sk_ptr` or `sk_cookie` (`skc_cookie` of the `struct sock_common`
/// of `struct sock`) from `cookie`, and otherwise adds 1 to `cookie_found`
/// and stores `sk_omem_alloc` into `omem`;
/// `inet6_sock_destruct` (`fentry`) returns 0 for a zero `cookie` or another
/// socket cookie, and adds 1 to `cookie_found` and stores `sk` into `sk_ptr`
/// where the `int` storage of `sk_storage` holds `0xdeadbeef`;
/// `sched_process_fork` (`tp_btf`) returns 0 where `parent->tgid` differs
/// from `bench_pid`, creates the 64-byte storage of `task_storage_map` for
/// `child` with `BPF_LOCAL_STORAGE_GET_F_CREATE` (1) and adds 1 to
/// `create_cnts` or `create_errs`; `socket_post_create`
/// (`lsm.s/socket_post_create`) does so with the socket storage of
/// `sk_storage_map` for `sock->sk` (`struct socket`) for the pid of
/// `bench_pid` and a non-null socket; `get_local` (`fentry/sys_getpgid`)
/// creates the `int` task storage of `task_storage` from the frame `idx = 0`,
/// stores 3, deletes it and adds 1 to `hits`; `pregp_step` stores
/// `bpf_ktime_get_ns()` into `current_gp_start`; `postgp` adds 1 to
/// `unexpected` where `current_gp_start` stands 0 and `postgp_seen` holds,
/// and otherwise adds the elapsed time to `gp_times` and 1 to `gp_hits`,
/// clears `current_gp_start` and sets `postgp_seen`; `call_rcu_tasks_trace`
/// (`syscall`) returns `bpf_kfunc_call_test_call_rcu_tasks_trace(&done)`.
/// The configured 7.3 tree defines neither `rcu_tasks_trace_pregp_step` nor
/// `rcu_tasks_trace_postgp` (`kernel/rcu/tasks.h`), so libbpf ends
/// `local_storage_rcu_tasks_trace_bench__open_and_load` at the attach targets
/// of `pregp_step` and `postgp` before the object reaches the kernel, and
/// `get_local`, `pregp_step` and `postgp` read as bodies of [`ended`]
/// alone.
/// Each field load reaches its field by name, a probe load;
/// `bpf_sk_storage_free` and `inet6_sock_destruct` take the one `sk` argument
/// of their target as their context. `prog_tests/sk_storage_omem_uncharge.c`
/// and `prog_tests/map_kptr.c` state `ASSERT_OK_PTR(skel, ...)` on
/// `sk_storage_omem_uncharge__open_and_load` and
/// `rcu_tasks_trace_gp__open_and_load`, and
/// `benchs/bench_local_storage_create.c` and `benchs/
/// bench_local_storage_rcu_tasks_trace.c` call `exit(1)` past a
/// failing `__open_and_load`: the kernel loads the five programs of the
/// other objects. The
/// `socket_post_create` of `bench_local_storage_create.c` takes the 5
/// arguments of its hook and the return slot as its context (`sock` at 0).
const _: () = {
    static SK_STORAGE: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 4, 0, BPF_F_NO_PREALLOC);
    static TASK_STORAGE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 64, 0, BPF_F_NO_PREALLOC);
    static SK_STORAGE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_SK_STORAGE, 4, 64, 0, BPF_F_NO_PREALLOC);

    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    #[inline(always)]
    fn btf_load<T>(base: *const T, off: usize, size: u32) -> u64 {
        let mut value: u64 = 0;
        bpf_probe_read_kernel(
            (&raw mut value).cast(),
            u64::from(size),
            field_of(base, off),
        );
        value
    }

    #[inline(always)]
    fn sync_add(global: &mut i64, value: i64) {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicI64::from_ptr(ptr::from_mut(global)) }
            .fetch_add(value, Relaxed);
    }

    #[inline(never)]
    fn bpf_sk_storage_free(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        sk_ptr: &u64,
        cookie: &u64,
        cookie_found: &mut i32,
        omem: &mut u32,
    ) -> u64 {
        let sk = kernel_pointer::<kernel::Sock>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        if *sk_ptr != address(sk) {
            return 0;
        }
        if btf_member::<_, u64>(sk, field!(Sock, __sk_common.skc_cookie))
            != *cookie
        {
            return 0;
        }
        *cookie_found = cookie_found.wrapping_add(1);
        *omem = btf_member(sk, field!(Sock, sk_omem_alloc));
        0
    }

    #[inline(never)]
    fn inet6_sock_destruct(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        sk_ptr: &mut u64,
        cookie: &u64,
        cookie_found: &mut i32,
    ) -> u64 {
        let sk_storage = &raw const SK_STORAGE;
        let sk = kernel_pointer::<kernel::Sock>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        if *cookie == 0
            || btf_member::<_, u64>(sk, field!(Sock, __sk_common.skc_cookie))
                != *cookie
        {
            return 0;
        }
        let value =
            bpf_sk_storage_get(sk_storage, sk.cast(), ptr::null_mut(), 0);
        if !value.is_null() && load32(value, 0) == 0xdeadbeef {
            *cookie_found = cookie_found.wrapping_add(1);
            *sk_ptr = address(sk);
        }
        0
    }

    pending!(bpf_sk_storage_free, inet6_sock_destruct => [LinuxSafe, XDP]);

    #[inline(never)]
    fn sched_process_fork(
        context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_RAW_TP,
        >,
        bench_pid: &u32,
        create_cnts: &mut i64,
        create_errs: &mut i64,
    ) -> u64 {
        let context = ptr::from_ref(context).cast::<u8>();
        let parent = trusted_argument::<kernel::TaskStruct>(context, 0);
        let child = trusted_argument::<kernel::TaskStruct>(context, 1);
        let task_storage_map = &raw const TASK_STORAGE_MAP;
        if parent.tgid.cast_unsigned() != *bench_pid {
            return 0;
        }
        let stg = bpf_task_storage_get(
            task_storage_map,
            child.get(),
            ptr::null_mut(),
            1,
        );
        if stg.is_null() {
            sync_add(create_errs, 1);
        } else {
            sync_add(create_cnts, 1);
        }
        0
    }

    #[inline(never)]
    fn socket_post_create(
        context: &BpfRawTracepointArgs<
            6,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::SocketPostCreate,
        >,
        bench_pid: &u32,
        create_cnts: &mut i64,
        create_errs: &mut i64,
        pid_tgid: u64,
    ) -> u64 {
        let sock = trusted_argument::<kernel::Socket>(
            ptr::from_ref(context).cast::<u8>(),
            0,
        )
        .as_ptr();
        let sk_storage_map = &raw const SK_STORAGE_MAP;
        let sk: *const u8 =
            kernel_pointer(btf_load(sock, field!(Socket, sk), 8));
        let pid = low32(pid_tgid >> 32);
        if pid != *bench_pid || sk.is_null() {
            return bounded(0, -4095, 0);
        }
        let stg =
            bpf_sk_storage_get(sk_storage_map, sk.cast(), ptr::null_mut(), 1);
        if stg.is_null() {
            sync_add(create_errs, 1);
        } else {
            sync_add(create_cnts, 1);
        }
        bounded(0, -4095, 0)
    }

    pending!(sched_process_fork, socket_post_create => [LinuxSafe, XDP]);

    #[inline(never)]
    fn get_local(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn pregp_step(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn postgp(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        ended()
    }

    #[inline(never)]
    fn call_rcu_tasks_trace(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        done: &mut i32,
    ) -> u64 {
        sleepable();
        i64::from(
            low32(bpf_kfunc_call_test_call_rcu_tasks_trace(ptr::from_mut(
                done,
            )))
            .cast_signed(),
        )
        .cast_unsigned()
    }

    pending!(call_rcu_tasks_trace => [LinuxSafe, XDP]);
    breaks!(get_local, pregp_step, postgp => [LinuxSafe, XDP]);
};

/// `progs/preempted_bpf_ma_op.c:29` to `:106`: the `bpf_loop` callbacks
/// `del_array` and `add_array` take the value of `array` (2048 entries, the
/// 8-byte `struct map_value` whose `__kptr` field `data` stands at 0) at the
/// frame `int` the loop context points to, returning 1 at null;
/// `del_array` swaps null into `data` and drops the old object
/// (`bpf_obj_drop`), `add_array` allocates a `struct bin_data` (256 bytes of
/// `data` and a `struct bpf_spin_lock` at 256) through `bpf_obj_new`, sets
/// the global `nomem_err` and returns 1 at null, swaps it into `data` and
/// drops the old object; each adds 1 to the index and returns 0.
/// `del_then_add_array(from)` runs `bpf_loop(512, del_array, &i, 0)` and
/// `bpf_loop(512, add_array, &i, 0)` from `i = from`; `test0` to `test3`
/// (`fentry/bpf_fentry_test1` to `4`, `BPF_PROG2`) run it from 0, 512,
/// 1024 and 1536 and return 0. The map and the local type id the loader
/// writes (`bpf_core_type_id_local(struct bin_data)`), which the callbacks
/// reach with no parameter, read as `static` items of the block.
/// `prog_tests/preempted_bpf_ma_op.c` states `ASSERT_OK_PTR(skel,
/// "open_and_load")`: the kernel loads the four programs.
const _: () = {
    /// `struct bin_data` (`progs/preempted_bpf_ma_op.c`, 260 bytes): `data` 0,
    /// `lock` 256.
    #[repr(C)]
    struct BinData {
        data: [u8; 256],
        lock: BpfSpinLock,
    }

    /// `struct map_value` (`progs/preempted_bpf_ma_op.c`, 8 bytes): `data` 0.
    #[repr(C)]
    struct MapValue {
        data: Kptr<BinData>,
    }

    static ARRAY: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 2048, 0).value::<MapValue>();
    static mut BIN_DATA_ID: u64 = 0;
    static mut NOMEM_ERR: bool = false;

    #[inline(never)]
    extern "C" fn del_array(_i: u64, from: *mut u8) -> i64 {
        let value = bpf_map_lookup_elem(&raw const ARRAY, from);
        if value.is_null() {
            return 1;
        }
        let old = bpf_kptr_xchg(member!(value, MapValue, data), None);
        if let Some(old) = old {
            bpf_obj_drop(old.cast());
        }
        store32(from, 0, load32(from, 0).wrapping_add(1));
        0
    }

    #[inline(never)]
    extern "C" fn add_array(_i: u64, from: *mut u8) -> i64 {
        let value = bpf_map_lookup_elem(&raw const ARRAY, from);
        if value.is_null() {
            return 1;
        }
        // SAFETY: the loader writes the local type id before the run, and
        // the program reads it alone.
        let Some(new) = bpf_obj_new(unsafe { *(&raw const BIN_DATA_ID) })
        else {
            // SAFETY: the program writes the global `nomem_err` alone.
            unsafe { *(&raw mut NOMEM_ERR) = true };
            return 1;
        };
        let old =
            bpf_kptr_xchg(member!(value, MapValue, data), Some(new.cast()));
        if let Some(old) = old {
            bpf_obj_drop(old.cast());
        }
        store32(from, 0, load32(from, 0).wrapping_add(1));
        0
    }

    #[inline(always)]
    fn del_then_add_array(from: i32) {
        let mut i = from;
        bpf_loop(512, del_array, (&raw mut i).cast(), 0);
        i = from;
        bpf_loop(512, add_array, (&raw mut i).cast(), 0);
    }

    #[inline(never)]
    fn test0(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        _a: i32,
    ) -> u64 {
        del_then_add_array(0);
        0
    }

    #[inline(never)]
    fn test1(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        _a: i32,
        _b: u64,
    ) -> u64 {
        del_then_add_array(512);
        0
    }

    #[inline(never)]
    fn test2(
        _context: &BpfRawTracepointArgs<
            3,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        _a: i8,
        _b: i32,
        _c: u64,
    ) -> u64 {
        del_then_add_array(1024);
        0
    }

    #[inline(never)]
    fn test3(
        _context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        _a: *const u8,
        _b: i8,
        _c: i32,
        _d: u64,
    ) -> u64 {
        del_then_add_array(1536);
        0
    }

    pending!(test0, test1, test2, test3 => [LinuxSafe, XDP]);
};

/// `progs/bpf_ma_ttrace.c:24`, `check_ttrace`: the `syscall` program casts
/// the address of `htab` to `struct bpf_htab` through `bpf_core_cast`
/// (`bpf_rdonly_cast` with the kernel type id the loader writes, read
/// through probe loads), reads `ma.cache` through `BPF_CORE_READ`,
/// zeroes the globals `nr_caches`, `in_progress` and `not_freed`, and for
/// each `cpu` of `bpf_for(cpu, 0, nr_cpus)` returns -1 where
/// `bpf_probe_read_kernel` of the per-CPU offset at `&__per_cpu_offset +
/// cpu` (the typeless ksym, an argument of the body) fails, casts `cache +
/// off` to `struct bpf_mem_cache`, and adds 1 to `nr_caches` for a nonzero
/// `unit_size`, to `in_progress` for a nonzero `call_rcu_ttrace_in_progress`
/// and to `not_freed` where `free_by_rcu_ttrace.first` or
/// `waiting_for_gp_ttrace.first` stands non-null; it returns 0. Each field
/// load reaches its field by name. `prog_tests/bpf_ma_ttrace.c` states
/// `ASSERT_OK_PTR(skel, "open_and_load")`: the kernel loads the program.
const _: () = {
    static HTAB: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 4096, BPF_F_NO_PREALLOC);

    use core::mem::MaybeUninit;

    #[repr(C)]
    struct Bss {
        nr_cpus: i32,
        nr_caches: i32,
        in_progress: i32,
        not_freed: i32,
    }

    #[inline(always)]
    fn probe_load<T>(base: *const T, off: usize, size: u32) -> u64 {
        let mut value: u64 = 0;
        bpf_probe_read_kernel(
            (&raw mut value).cast(),
            u64::from(size),
            field_of(base, off),
        );
        value
    }

    #[inline(never)]
    fn check_ttrace(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        per_cpu_offset: *const u8,
        bpf_htab_id: u32,
        bpf_mem_cache_id: u32,
        bss: &mut Bss,
    ) -> u64 {
        sleepable();
        let htab = &raw const HTAB;
        let h = bpf_rdonly_cast(htab.cast(), u64::from(bpf_htab_id))
            .cast::<kernel::BpfHtab>();
        let cache = probe_load(h, field!(BpfHtab, ma.cache), 8);
        let offsets = per_cpu_offset;
        let mut off: u64 = 0;
        bss.nr_caches = 0;
        bss.in_progress = 0;
        bss.not_freed = 0;
        let nr_cpus = bss.nr_cpus;
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, i64::from(nr_cpus).cast_unsigned());
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let cpu = low32(load32(t, 0)).cast_signed();
            if !(0..nr_cpus).contains(&cpu) {
                break;
            }
            let entry = offsets
                .wrapping_add(8 * offset(i64::from(cpu).cast_unsigned()));
            if bpf_probe_read_kernel((&raw mut off).cast(), 8, entry)
                .cast_signed()
                != 0
            {
                bpf_iter_num_destroy(it);
                return (-1_i64).cast_unsigned();
            }
            let c = bpf_rdonly_cast(
                ptr::with_exposed_provenance(offset(cache.wrapping_add(off))),
                u64::from(bpf_mem_cache_id),
            )
            .cast::<kernel::BpfMemCache>();
            if probe_load(c, field!(BpfMemCache, unit_size), 4) != 0 {
                bss.nr_caches = bss.nr_caches.wrapping_add(1);
            }
            if probe_load(
                c,
                field!(BpfMemCache, call_rcu_ttrace_in_progress),
                4,
            ) != 0
            {
                bss.in_progress = bss.in_progress.wrapping_add(1);
            }
            if probe_load(c, field!(BpfMemCache, free_by_rcu_ttrace.first), 8)
                != 0
                || probe_load(
                    c,
                    field!(BpfMemCache, waiting_for_gp_ttrace.first),
                    8,
                ) != 0
            {
                bss.not_freed = bss.not_freed.wrapping_add(1);
            }
        }
        bpf_iter_num_destroy(it);
        0
    }

    pending!(check_ttrace => [LinuxSafe, XDP]);
};

/// `progs/test_bpf_ma.c:10` to `:285`: four `?fentry` programs on
/// `sys_nanosleep`, each returning 0 for a thread whose low 32 bits of
/// `bpf_get_current_pid_tgid()` stand apart from the global `pid`.
/// `DEFINE_ARRAY_WITH_KPTR(_size)` instantiates, for each of the eleven sizes
/// of `data_sizes` (16 to 4096), the object `struct bin_data_<size>` (`char
/// data[_size - sizeof(void *)]`), the value `struct map_value_<size>` (the
/// referenced kptr `data` at 0) and the map `array_<size>` (array of 128 of
/// them under an `int` key), and `DEFINE_ARRAY_WITH_PERCPU_KPTR(_size)`, for
/// each of the nine sizes of `percpu_data_sizes` (8 to 512), the object
/// `struct percpu_bin_data_<size>` (`char data[_size]`), the value `struct
/// map_value_percpu_<size>` (the per-CPU kptr `data` at 0) and the map
/// `array_percpu_<size>`. `CALL_BATCH_ALLOC`, `CALL_BATCH_ALLOC_FREE`,
/// `CALL_BATCH_PERCPU_ALLOC` and `CALL_BATCH_PERCPU_ALLOC_FREE` inline the
/// `static __always_inline` functions `batch_alloc`, `batch_free`,
/// `batch_percpu_alloc` and `batch_percpu_free` once per size, each copy
/// naming its own map through its `ld_imm64` (`&array_<size>`), so each size
/// reads as its own map static and its own pair of functions.
/// `test_batch_alloc_free` and `test_free_through_map_free` take, for each
/// size, the `batch` (128, 64 for 512, 32 for 1024, 16 for 2048, 8 for 4096)
/// keys of the map, allocate an object of the BTF id `data_btf_ids[idx]` (the
/// `const volatile` the loader writes) through `bpf_obj_new_impl`, exchange
/// it into the kptr and set `err` to 1, 2 or 3 and return at a null value, a
/// null object or an old object it drops; the first then exchanges each
/// object out again and drops it (`err` 4 and 5).
/// `test_batch_percpu_alloc_free` and `test_percpu_free_through_map_free` do
/// the same with the nine per-CPU sizes through `bpf_percpu_obj_new_impl` and
/// `bpf_percpu_obj_drop`, skipping a null object or a null old object. Each
/// object stays in one register from the allocation to the exchange or the
/// drop, so each reads as the owned [`Referenced`] object of its size.
/// "batch_alloc_free" to "percpu_free_through_map_free" of
/// `prog_tests/test_bpf_ma.c` state `ASSERT_OK(err, "load")` on
/// `test_bpf_ma__load` with each program autoloaded: the kernel loads the four
/// programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro array_with_kptr($(
        $size:literal: $data:ident, $value:ident, $array:ident, $alloc:ident,
        $free:ident;
    )+) {
        $(
            #[repr(C)]
            struct $data {
                data: [u8; $size - 8],
            }

            #[repr(C)]
            struct $value {
                data: Kptr<$data>,
            }

            static $array: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 128, 0)
                .value::<$value>();

            #[inline(always)]
            fn $alloc(
                batch: u32,
                idx: usize,
                data_btf_ids: &[u32; 11],
                err: &mut i32,
            ) {
                let map = &raw const $array;
                let mut i: u32 = 0;
                while i < batch {
                    let key = i;
                    let value = bpf_map_lookup_elem(map, (&raw const key).cast());
                    if value.is_null() {
                        *err = 1;
                        return;
                    }
                    let Some(new) = bpf_obj_new_impl(
                        u64::from(data_btf_ids[idx]),
                        ptr::null_mut(),
                    ) else {
                        *err = 2;
                        return;
                    };
                    let old = bpf_kptr_xchg(
                        member!(value, $value, data),
                        Some(new.cast::<$data>()),
                    );
                    if let Some(old) = old {
                        bpf_obj_drop(old.cast());
                        *err = 3;
                        return;
                    }
                    i += 1;
                }
            }

            #[inline(always)]
            fn $free(batch: u32, err: &mut i32) {
                let map = &raw const $array;
                let mut i: u32 = 0;
                while i < batch {
                    let key = i;
                    let value = bpf_map_lookup_elem(map, (&raw const key).cast());
                    if value.is_null() {
                        *err = 4;
                        return;
                    }
                    let Some(old) =
                        bpf_kptr_xchg(member!(value, $value, data), None)
                    else {
                        *err = 5;
                        return;
                    };
                    bpf_obj_drop(old.cast());
                    i += 1;
                }
            }
        )+
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro array_with_percpu_kptr($(
        $size:literal: $data:ident, $value:ident, $array:ident, $alloc:ident,
        $free:ident;
    )+) {
        $(
            #[repr(C)]
            struct $data {
                data: [u8; $size],
            }

            #[repr(C)]
            struct $value {
                data: PercpuKptr<$data>,
            }

            static $array: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 128, 0)
                .value::<$value>();

            #[inline(always)]
            fn $alloc(
                batch: u32,
                idx: usize,
                percpu_data_btf_ids: &[u32; 11],
                err: &mut i32,
            ) {
                let map = &raw const $array;
                let mut i: u32 = 0;
                while i < batch {
                    let key = i;
                    i += 1;
                    let value = bpf_map_lookup_elem(map, (&raw const key).cast());
                    if value.is_null() {
                        *err = 1;
                        return;
                    }
                    let Some(new) = bpf_percpu_obj_new_impl(
                        u64::from(percpu_data_btf_ids[idx]),
                        ptr::null_mut(),
                    ) else {
                        continue;
                    };
                    let old = bpf_kptr_xchg(
                        member!(value, $value, data),
                        Some(new.cast::<$data>()),
                    );
                    if let Some(old) = old {
                        bpf_percpu_obj_drop(old.cast());
                        *err = 2;
                        return;
                    }
                }
            }

            #[inline(always)]
            fn $free(batch: u32, err: &mut i32) {
                let map = &raw const $array;
                let mut i: u32 = 0;
                while i < batch {
                    let key = i;
                    i += 1;
                    let value = bpf_map_lookup_elem(map, (&raw const key).cast());
                    if value.is_null() {
                        *err = 3;
                        return;
                    }
                    let Some(old) =
                        bpf_kptr_xchg(member!(value, $value, data), None)
                    else {
                        continue;
                    };
                    bpf_percpu_obj_drop(old.cast());
                }
            }
        )+
    }

    array_with_kptr!(
        16: BinData16, MapValue16, ARRAY_16, batch_alloc_16, batch_free_16;
        32: BinData32, MapValue32, ARRAY_32, batch_alloc_32, batch_free_32;
        64: BinData64, MapValue64, ARRAY_64, batch_alloc_64, batch_free_64;
        96: BinData96, MapValue96, ARRAY_96, batch_alloc_96, batch_free_96;
        128: BinData128, MapValue128, ARRAY_128, batch_alloc_128,
            batch_free_128;
        192: BinData192, MapValue192, ARRAY_192, batch_alloc_192,
            batch_free_192;
        256: BinData256, MapValue256, ARRAY_256, batch_alloc_256,
            batch_free_256;
        512: BinData512, MapValue512, ARRAY_512, batch_alloc_512,
            batch_free_512;
        1024: BinData1024, MapValue1024, ARRAY_1024, batch_alloc_1024,
            batch_free_1024;
        2048: BinData2048, MapValue2048, ARRAY_2048, batch_alloc_2048,
            batch_free_2048;
        4096: BinData4096, MapValue4096, ARRAY_4096, batch_alloc_4096,
            batch_free_4096;
    );

    array_with_percpu_kptr!(
        8: PercpuBinData8, MapValuePercpu8, ARRAY_PERCPU_8,
            batch_percpu_alloc_8, batch_percpu_free_8;
        16: PercpuBinData16, MapValuePercpu16, ARRAY_PERCPU_16,
            batch_percpu_alloc_16, batch_percpu_free_16;
        32: PercpuBinData32, MapValuePercpu32, ARRAY_PERCPU_32,
            batch_percpu_alloc_32, batch_percpu_free_32;
        64: PercpuBinData64, MapValuePercpu64, ARRAY_PERCPU_64,
            batch_percpu_alloc_64, batch_percpu_free_64;
        96: PercpuBinData96, MapValuePercpu96, ARRAY_PERCPU_96,
            batch_percpu_alloc_96, batch_percpu_free_96;
        128: PercpuBinData128, MapValuePercpu128, ARRAY_PERCPU_128,
            batch_percpu_alloc_128, batch_percpu_free_128;
        192: PercpuBinData192, MapValuePercpu192, ARRAY_PERCPU_192,
            batch_percpu_alloc_192, batch_percpu_free_192;
        256: PercpuBinData256, MapValuePercpu256, ARRAY_PERCPU_256,
            batch_percpu_alloc_256, batch_percpu_free_256;
        512: PercpuBinData512, MapValuePercpu512, ARRAY_PERCPU_512,
            batch_percpu_alloc_512, batch_percpu_free_512;
    );

    #[inline(never)]
    fn test_batch_alloc_free(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        pid_tgid: u64,
        pid: &u32,
        data_btf_ids: &[u32; 11],
        err: &mut i32,
    ) -> u64 {
        if low32(pid_tgid) != *pid {
            return 0;
        }
        batch_alloc_16(128, 0, data_btf_ids, err);
        batch_free_16(128, err);
        batch_alloc_32(128, 1, data_btf_ids, err);
        batch_free_32(128, err);
        batch_alloc_64(128, 2, data_btf_ids, err);
        batch_free_64(128, err);
        batch_alloc_96(128, 3, data_btf_ids, err);
        batch_free_96(128, err);
        batch_alloc_128(128, 4, data_btf_ids, err);
        batch_free_128(128, err);
        batch_alloc_192(128, 5, data_btf_ids, err);
        batch_free_192(128, err);
        batch_alloc_256(128, 6, data_btf_ids, err);
        batch_free_256(128, err);
        batch_alloc_512(64, 7, data_btf_ids, err);
        batch_free_512(64, err);
        batch_alloc_1024(32, 8, data_btf_ids, err);
        batch_free_1024(32, err);
        batch_alloc_2048(16, 9, data_btf_ids, err);
        batch_free_2048(16, err);
        batch_alloc_4096(8, 10, data_btf_ids, err);
        batch_free_4096(8, err);
        0
    }

    #[inline(never)]
    fn test_free_through_map_free(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        pid_tgid: u64,
        pid: &u32,
        data_btf_ids: &[u32; 11],
        err: &mut i32,
    ) -> u64 {
        if low32(pid_tgid) != *pid {
            return 0;
        }
        batch_alloc_16(128, 0, data_btf_ids, err);
        batch_alloc_32(128, 1, data_btf_ids, err);
        batch_alloc_64(128, 2, data_btf_ids, err);
        batch_alloc_96(128, 3, data_btf_ids, err);
        batch_alloc_128(128, 4, data_btf_ids, err);
        batch_alloc_192(128, 5, data_btf_ids, err);
        batch_alloc_256(128, 6, data_btf_ids, err);
        batch_alloc_512(64, 7, data_btf_ids, err);
        batch_alloc_1024(32, 8, data_btf_ids, err);
        batch_alloc_2048(16, 9, data_btf_ids, err);
        batch_alloc_4096(8, 10, data_btf_ids, err);
        0
    }

    #[inline(never)]
    fn test_batch_percpu_alloc_free(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        pid_tgid: u64,
        pid: &u32,
        percpu_data_btf_ids: &[u32; 11],
        err: &mut i32,
    ) -> u64 {
        if low32(pid_tgid) != *pid {
            return 0;
        }
        batch_percpu_alloc_8(128, 0, percpu_data_btf_ids, err);
        batch_percpu_free_8(128, err);
        batch_percpu_alloc_16(128, 1, percpu_data_btf_ids, err);
        batch_percpu_free_16(128, err);
        batch_percpu_alloc_32(128, 2, percpu_data_btf_ids, err);
        batch_percpu_free_32(128, err);
        batch_percpu_alloc_64(128, 3, percpu_data_btf_ids, err);
        batch_percpu_free_64(128, err);
        batch_percpu_alloc_96(128, 4, percpu_data_btf_ids, err);
        batch_percpu_free_96(128, err);
        batch_percpu_alloc_128(128, 5, percpu_data_btf_ids, err);
        batch_percpu_free_128(128, err);
        batch_percpu_alloc_192(128, 6, percpu_data_btf_ids, err);
        batch_percpu_free_192(128, err);
        batch_percpu_alloc_256(128, 7, percpu_data_btf_ids, err);
        batch_percpu_free_256(128, err);
        batch_percpu_alloc_512(64, 8, percpu_data_btf_ids, err);
        batch_percpu_free_512(64, err);
        0
    }

    #[inline(never)]
    fn test_percpu_free_through_map_free(
        _ctx: &BpfRawTracepointArgs<1, BPF_PROG_TYPE_TRACING, BPF_TRACE_FENTRY>,
        pid_tgid: u64,
        pid: &u32,
        percpu_data_btf_ids: &[u32; 11],
        err: &mut i32,
    ) -> u64 {
        if low32(pid_tgid) != *pid {
            return 0;
        }
        batch_percpu_alloc_8(128, 0, percpu_data_btf_ids, err);
        batch_percpu_alloc_16(128, 1, percpu_data_btf_ids, err);
        batch_percpu_alloc_32(128, 2, percpu_data_btf_ids, err);
        batch_percpu_alloc_64(128, 3, percpu_data_btf_ids, err);
        batch_percpu_alloc_96(128, 4, percpu_data_btf_ids, err);
        batch_percpu_alloc_128(128, 5, percpu_data_btf_ids, err);
        batch_percpu_alloc_192(128, 6, percpu_data_btf_ids, err);
        batch_percpu_alloc_256(128, 7, percpu_data_btf_ids, err);
        batch_percpu_alloc_512(64, 8, percpu_data_btf_ids, err);
        0
    }

    pending!(
        test_batch_alloc_free,
        test_free_through_map_free,
        test_batch_percpu_alloc_free,
        test_percpu_free_through_map_free,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_task_local_data.c:9` to `:63` with
/// `progs/task_local_data.bpf.h`, `task_main`: a `syscall` program that
/// initializes a `struct tld_object` for the current task (the task storage
/// `tld_data_map` without creation, `-ENODATA` (-61) at null, returning 1;
/// `tld_key_map` with `BPF_LOCAL_STORAGE_GET_F_CREATE` (1) up to
/// `TLD_KEY_MAP_CREATE_RETRY` (10) times through `bpf_for`, `-ENOMEM` (-12)
/// at null) and reads `value0`, `value1` and `value2` through
/// `tld_get_data`: the `__uptr` page `data` (0 of `struct tld_map_value`,
/// 4096 bytes), the key offset `key.off` (an `s16` at 0, 2 and 4 of `struct
/// tld_keys`) taken where it stands positive and below `__PAGE_SIZE - size`,
/// or otherwise, for a count `-off` below `meta->cnt` (the `__uptr` page
/// `meta` 8, `start` 16), the offset `__tld_fetch_key` finds by walking the
/// 64-byte `struct tld_metadata` entries (`name` of `TLD_NAME_LEN` 62,
/// `size` at 62) through `bpf_for` up to `TLD_MAX_DATA_CNT` (63), comparing
/// names through `bpf_strncmp` and adding `TLD_ROUND_UP(size, 8)` up to
/// `TLD_DATA_SIZE` (4088), written back into the key; it stores the two
/// `int`s and the 32-byte struct into the globals and returns 2, 3 or 4 at
/// a null answer, 5 where `value_not_exist` answers, and 0.
/// `prog_tests/test_task_local_data.c` states `ASSERT_OK_PTR(skel,
/// "skel_open_and_load")` on `test_task_local_data__open_and_load()`: the
/// kernel loads the program.
const _: () = {
    static TLD_DATA_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 24, 0, BPF_F_NO_PREALLOC);
    static TLD_KEY_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 8, 0, BPF_F_NO_PREALLOC);

    #[inline(always)]
    fn tld_fetch_key(data_map: *mut u8, name: *const u8, i_start: i32) -> i32 {
        let mut off: i32 = 0;
        if data_map.is_null()
            || load_kptr(data_map, 0).is_null()
            || load_kptr(data_map, 8).is_null()
        {
            return 0;
        }
        let start = i32::from(low16(load16(data_map, 16)));
        let meta = load_kptr(data_map, 8);
        let cnt = i32::from(low16(load16(meta, 0)));
        let metadata = meta.wrapping_add(4);
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, i64::from(cnt).cast_unsigned());
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if !(0..cnt).contains(&i) {
                break;
            }
            if i >= 63 {
                break;
            }
            let entry = metadata
                .wrapping_add(offset(u64::from(i.cast_unsigned())) * 64);
            if i >= i_start && bpf_strncmp(entry, 62, name).cast_signed() == 0 {
                bpf_iter_num_destroy(it);
                return start.wrapping_add(off);
            }
            let size = i32::from(low16(load16(entry, 62)));
            off = off.wrapping_add(((size - 1) | (8 - 1)) + 1);
            if off > 4096 - 8 {
                break;
            }
        }
        bpf_iter_num_destroy(it);
        cnt.wrapping_neg()
    }

    #[inline(always)]
    fn tld_get_data(
        data_map: *mut u8,
        key_map: *mut u8,
        key: isize,
        name: *const u8,
        size: i64,
    ) -> *mut u8 {
        let mut data = ptr::null_mut::<u8>();
        let base = load_kptr(data_map, 0);
        let mut off = i64::from(low16(load16(key_map, key)).cast_signed());
        if !base.is_null() {
            if off > 0 {
                if off < 4096 - size {
                    data = base.wrapping_add(offset(off.cast_unsigned()));
                }
            } else {
                let cnt = off.wrapping_neg();
                let meta = load_kptr(data_map, 8);
                if !meta.is_null() && cnt < i64::from(low16(load16(meta, 0))) {
                    off = i64::from(tld_fetch_key(
                        data_map,
                        name,
                        low32(cnt.cast_unsigned()).cast_signed(),
                    ));
                    store16(key_map, key, off.cast_unsigned());
                    if off < 4096 - size && off > 0 {
                        data = base.wrapping_add(offset(off.cast_unsigned()));
                    }
                }
            }
        }
        data
    }

    #[inline(never)]
    fn task_main(
        _ctx: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        test_value0: &mut i32,
        test_value1: &mut i32,
        test_value2: &mut [u64; 4],
    ) -> u64 {
        sleepable();
        let tld_data_map = &raw const TLD_DATA_MAP;
        let tld_key_map = &raw const TLD_KEY_MAP;
        let task = bpf_get_current_task_btf();
        let data_map =
            bpf_task_storage_get(tld_data_map, task, ptr::null_mut(), 0);
        if data_map.is_null() {
            return 1;
        }
        let mut key_map = ptr::null_mut::<u8>();
        let mut it = MaybeUninit::<u64>::uninit();
        let it = it.as_mut_ptr().cast::<u8>();
        bpf_iter_num_new(it, 0, 10);
        loop {
            let t = bpf_iter_num_next(it);
            if t.is_null() {
                break;
            }
            let i = low32(load32(t, 0)).cast_signed();
            if !(0..10).contains(&i) {
                break;
            }
            key_map =
                bpf_task_storage_get(tld_key_map, task, ptr::null_mut(), 1);
            if !key_map.is_null() {
                break;
            }
        }
        bpf_iter_num_destroy(it);
        if key_map.is_null() {
            return 1;
        }
        let int_p = tld_get_data(data_map, key_map, 0, b"value0\0".as_ptr(), 4);
        if int_p.is_null() {
            return 2;
        }
        *test_value0 = low32(load32(int_p, 0)).cast_signed();
        let int_p = tld_get_data(data_map, key_map, 2, b"value1\0".as_ptr(), 4);
        if int_p.is_null() {
            return 3;
        }
        *test_value1 = low32(load32(int_p, 0)).cast_signed();
        let struct_p =
            tld_get_data(data_map, key_map, 4, b"value2\0".as_ptr(), 32);
        if struct_p.is_null() {
            return 4;
        }
        let mut i = 0;
        while i < 4 {
            test_value2[i] = load64(struct_p, (i * 8).cast_signed());
            i += 1;
        }
        let int_p = tld_get_data(
            data_map,
            key_map,
            6,
            b"value_not_exist\0".as_ptr(),
            4,
        );
        if !int_p.is_null() {
            return 5;
        }
        0
    }

    pending!(task_main => [LinuxSafe, XDP]);
};
