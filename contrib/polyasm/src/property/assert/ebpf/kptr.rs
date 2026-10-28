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
//!
//! The value of `array_map` of `progs/map_kptr_fail.c` reads as the 32 bytes
//! of its `struct map_value` (`buf` 0, `unref_ptr` 8, `ref_ptr` 16,
//! `ref_memb_ptr` 24), and the value of the `map_kptr` of `test_verifier.c`
//! as the 24 bytes of `struct btf_ptr` (the `__kptr_untrusted` field 0, the
//! `__kptr` fields 8 and 16). `struct prog_test_ref_kfunc` holds `a` 0, `b`
//! 4, `memb` 8, `next` 16 and `cnt` 24 in 32 bytes. A program whose local
//! functions look a map up reads each lookup as the foreign
//! [`bpf_map_lookup_elem`] on the map and the key the program writes.

use core::ptr;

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
fn probe32(pointer: *const u8, off: isize) -> u64 {
    let mut word = 0_u32;
    bpf_probe_read_kernel(
        ptr::from_mut(&mut word).cast(),
        4,
        pointer.wrapping_offset(off),
    );
    u64::from(word)
}

/// `*(u64 *)(pointer + off)` through an untrusted pointer: the probe load
/// of 8 bytes the kernel translates it to, zero where the address faults.
#[inline(always)]
fn probe64(pointer: *const u8, off: isize) -> u64 {
    let mut word = 0_u64;
    bpf_probe_read_kernel(
        ptr::from_mut(&mut word).cast(),
        8,
        pointer.wrapping_offset(off),
    );
    word
}

/// The `int` that `ctx->protocol` (16) of `struct __sk_buff` answers.
#[inline(always)]
fn protocol(context: &[u8; 192]) -> i32 {
    low32(load32(context.as_ptr(), 16)).cast_signed()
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
    fn size_not_bpf_dw(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        ended();
        0
    }

    #[inline(never)]
    fn non_const_var_off(context: &[u8; 192], v: Option<&mut [u8; 32]>) -> u64 {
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
        context: &[u8; 192],
        v: Option<&mut [u8; 32]>,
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
    fn misaligned_access_write(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        ended();
        0
    }

    #[inline(never)]
    fn misaligned_access_read(v: Option<&mut [u8; 32]>) -> u64 {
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
        context: &[u8; 192],
        v: Option<&mut [u8; 32]>,
    ) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let unref_ptr = load_kptr(v.as_ptr(), 8);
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
    fn reject_bad_type_match(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let unref_ptr = load_kptr(v.as_ptr(), 8);
        if unref_ptr.is_null() {
            return 0;
        }
        let _unref_ptr = unref_ptr.wrapping_add(4);
        ended();
        0
    }

    #[inline(never)]
    fn marked_as_untrusted_or_null(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let _r1 = load_kptr(v.as_ptr(), 8);
        ended();
        0
    }

    #[inline(never)]
    fn correct_btf_id_check_size(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let p = load_kptr(v.as_ptr(), 8);
        if p.is_null() {
            return 0;
        }
        ended()
    }

    #[inline(never)]
    fn inherit_untrusted_on_walk(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let unref_ptr = load_kptr(v.as_ptr(), 8);
        if unref_ptr.is_null() {
            return 0;
        }
        let _unref_ptr = probe64(unref_ptr, 16);
        ended();
        0
    }

    #[inline(never)]
    fn reject_kptr_xchg_on_unref(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        ended();
        0
    }

    #[inline(never)]
    fn mark_ref_as_untrusted_or_null(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let _r1 = load_kptr(v.as_ptr(), 16);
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
    fn reject_untrusted_store_to_ref(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let p = load_kptr(v.as_ptr(), 16);
        if p.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn reject_untrusted_xchg(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let p = load_kptr(v.as_ptr(), 16);
        if p.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn reject_bad_type_xchg(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        let mut scalar: u64 = 0;
        let ref_ptr = bpf_kfunc_call_test_acquire(&raw mut scalar);
        if ref_ptr.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn reject_member_of_ref_xchg(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        let mut scalar: u64 = 0;
        let ref_ptr = bpf_kfunc_call_test_acquire(&raw mut scalar);
        if ref_ptr.is_null() {
            return 0;
        }
        let _memb = ref_ptr.wrapping_add(8);
        ended();
        0
    }

    #[inline(never)]
    fn reject_indirect_helper_access(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(_v) = v else {
            return 0;
        };
        ended();
        0
    }

    #[inline(never)]
    fn write_func(p: *mut u8) -> i32 {
        if p.is_null() {
            return 0;
        }
        store32(p, 0, 42);
        42
    }

    #[inline(never)]
    fn reject_indirect_global_func_access(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        ended();
        u64::from(write_func(v.as_mut_ptr().wrapping_add(5)).cast_unsigned())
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
    fn kptr_xchg_ref_state(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let mut scalar: u64 = 0;
        let p = bpf_kfunc_call_test_acquire(&raw mut scalar);
        if p.is_null() {
            return 0;
        }
        let _old = bpf_kptr_xchg(v.as_mut_ptr().wrapping_add(16), p);
        0
    }

    #[inline(never)]
    fn kptr_xchg_possibly_null(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        let mut scalar: u64 = 0;
        let p = bpf_kfunc_call_test_acquire(&raw mut scalar);
        let p = bpf_kptr_xchg(v.as_mut_ptr().wrapping_add(16), p);
        if !p.is_null() {
            bpf_kfunc_call_test_release(p);
        }
        0
    }

    #[inline(never)]
    fn reject_scalar_store_to_kptr(v: Option<&mut [u8; 32]>) -> u64 {
        let Some(v) = v else {
            return 0;
        };
        store_kptr_scalar(v.as_mut_ptr(), 8, 0xBADC0DE);
        0
    }

    #[inline(never)]
    fn reject_imprecise_scalar_store_to_kptr(
        value: Option<&mut [u8; 32]>,
    ) -> u64 {
        let _key: u32 = 0;
        if let Some(r0) = value {
            let r6 = r0.as_mut_ptr();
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
    fn map_kptr_bpf_st_imm_0(value: Option<&mut [u8; 24]>) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr();
        store_kptr_scalar(r0, 0, 1);
        address(r0)
    }

    #[inline(never)]
    fn map_kptr_size_bpf_size_to_bytes_bpf_dw(
        value: Option<&mut [u8; 24]>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr();
        ended();
        address(r0)
    }

    #[inline(never)]
    fn map_kptr_map_value_non_const_var_off(
        value: Option<&mut [u8; 24]>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr();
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
        value: Option<&mut [u8; 24]>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr();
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
        value: Option<&mut [u8; 24]>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr().wrapping_add(7);
        ended();
        address(r0)
    }

    #[inline(never)]
    fn map_kptr_reject_var_off_0(value: Option<&mut [u8; 24]>) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr();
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
        value: Option<&mut [u8; 24]>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr();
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
        value: Option<&mut [u8; 24]>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let _r0 = load_kptr(r0.as_ptr(), 0);
        ended()
    }

    #[inline(never)]
    fn map_kptr_unref_correct_in_kernel_type_size(
        value: Option<&mut [u8; 24]>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = load_kptr(r0.as_ptr(), 0);
        if r0.is_null() {
            return 0;
        }
        ended()
    }

    #[inline(never)]
    fn map_kptr_unref_inherit_ptr_untrusted_on_struct_walk(
        value: Option<&mut [u8; 24]>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = load_kptr(r0.as_ptr(), 0);
        if r0.is_null() {
            return 0;
        }
        let _r1 = probe64(r0, 16);
        ended()
    }

    #[inline(never)]
    fn map_kptr_unref_no_reference_state_created(
        value: Option<&mut [u8; 24]>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = load_kptr(r0.as_ptr(), 0);
        if r0.is_null() {
            return address(r0);
        }
        address(r0)
    }

    #[inline(never)]
    fn map_kptr_unref_bpf_kptr_xchg_rejected(
        value: Option<&mut [u8; 24]>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let _r1 = r0.as_mut_ptr();
        let _r2: u64 = 0;
        ended();
        0
    }

    holds!(map_kptr_unref_no_reference_state_created => [LinuxSafe, XDP]);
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
    #[inline(never)]
    fn map_kptr_ref_loaded_pointer_marked_as_untrusted(
        value: Option<&mut [u8; 24]>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let _r1 = load_kptr(r0.as_ptr(), 8);
        ended()
    }

    #[inline(never)]
    fn map_kptr_ref_reject_off_0(value: Option<&mut [u8; 24]>) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr().wrapping_add(8);
        let r7 = r0;
        let r0 = bpf_kptr_xchg(r0, ptr::null_mut());
        if r0.is_null() {
            return 0;
        }
        let _r1 = r7.wrapping_add(8);
        let _r2 = r0.wrapping_add(8);
        ended()
    }

    #[inline(never)]
    fn map_kptr_ref_reference_state_created_and_released_on_xchg(
        value: Option<&mut [u8; 24]>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r7 = r0.as_mut_ptr().wrapping_add(8);
        let mut slot: u64 = 0;
        let r0 = bpf_kfunc_call_test_acquire(&raw mut slot);
        if r0.is_null() {
            return 0;
        }
        let _r0 = bpf_kptr_xchg(r7, r0);
        0
    }

    #[inline(never)]
    fn map_kptr_ref_reject_stx(value: Option<&mut [u8; 24]>) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr();
        let _r1 = r0;
        ended();
        address(r0)
    }

    #[inline(never)]
    fn map_kptr_ref_reject_st(value: Option<&mut [u8; 24]>) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r0 = r0.as_mut_ptr();
        ended();
        address(r0)
    }

    #[inline(never)]
    fn map_kptr_reject_helper_access_to_kptr(
        map: *const u8,
        value: Option<&mut [u8; 24]>,
    ) -> u64 {
        let _key: u32 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let _r1 = map;
        let _r2 = r0.as_mut_ptr().wrapping_add(2);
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
    fn stash_rb_nodes(mapval: Option<&mut [u8; 8]>, local_type_id: u64) -> u64 {
        let Some(_mapval) = mapval else {
            return 1;
        };
        let res = bpf_obj_new(local_type_id);
        if res.is_null() {
            return 1;
        }
        store64(res, 0, 40);
        ended();
        0
    }

    #[inline(never)]
    fn drop_rb_node_off(
        mapval: Option<&mut [u8; 8]>,
        local_type_id: u64,
    ) -> u64 {
        let Some(_mapval) = mapval else {
            return 1;
        };
        let res = bpf_obj_new(local_type_id);
        if res.is_null() {
            return 1;
        }
        bpf_obj_drop(res.wrapping_add(16));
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
    #[inline(never)]
    fn test_array_map_1(
        e: Option<&mut [u8; 16]>,
        local_type_id: u64,
        ret: &i64,
    ) -> u64 {
        let Some(e) = e else {
            return 0;
        };
        let p = bpf_percpu_obj_new(local_type_id);
        if p.is_null() {
            return 0;
        }
        let p = bpf_kptr_xchg(e.as_mut_ptr().wrapping_add(8), p);
        if !p.is_null() {
            bpf_percpu_obj_drop(p);
        }
        let _ret = *ret;
        ended();
        0
    }

    #[inline(never)]
    fn test_array_map_2(e: Option<&mut [u8; 16]>, local_type_id: u64) -> u64 {
        let Some(_e) = e else {
            return 0;
        };
        let p2 = bpf_percpu_obj_new(local_type_id);
        if p2.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn test_array_map_3(
        e: Option<&mut [u8; 16]>,
        local_type_id: u64,
        ret: &mut i64,
    ) -> u64 {
        let Some(e) = e else {
            return 0;
        };
        let p = bpf_percpu_obj_new(local_type_id);
        if p.is_null() {
            return 0;
        }
        let p1 = bpf_kptr_xchg(e.as_mut_ptr().wrapping_add(8), p);
        if !p1.is_null() {
            bpf_percpu_obj_drop(p1);
        }
        let v = bpf_this_cpu_ptr(p);
        *ret = load64(v, 0).cast_signed();
        0
    }

    #[inline(never)]
    fn test_array_map_4(local_type_id: u64) -> u64 {
        let p = bpf_percpu_obj_new(local_type_id);
        if p.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn test_array_map_5(local_type_id: u64) -> u64 {
        let p = bpf_obj_new(local_type_id);
        if p.is_null() {
            return 0;
        }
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
    fn reject_kernel_ptr_into_percpu_kptr(e: Option<&mut [u8; 8]>) -> u64 {
        let Some(_e) = e else {
            return 0;
        };
        let p = bpf_task_from_pid(1);
        if p.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn reject_plain_alloc_into_percpu_kptr(
        e: Option<&mut [u8; 16]>,
        local_type_id: u64,
    ) -> u64 {
        let Some(_e) = e else {
            return 0;
        };
        let p = bpf_obj_new(local_type_id);
        if p.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn test_array_map_6() -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_array_map_7() -> u64 {
        ended();
        0
    }

    #[inline(never)]
    fn test_array_map_8() -> u64 {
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
    #[inline(never)]
    fn uptr_write(datamap: *const u8) -> u64 {
        let task = bpf_get_current_task_btf();
        let v = bpf_task_storage_get(datamap, task, ptr::null_mut(), 1);
        if v.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn uptr_write_nested(datamap: *const u8) -> u64 {
        let task = bpf_get_current_task_btf();
        let v = bpf_task_storage_get(datamap, task, ptr::null_mut(), 1);
        if v.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn uptr_no_null_check(datamap: *const u8) -> u64 {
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
    fn uptr_kptr_xchg(datamap: *const u8) -> u64 {
        let task = bpf_get_current_task_btf();
        let v = bpf_task_storage_get(datamap, task, ptr::null_mut(), 1);
        if v.is_null() {
            return 0;
        }
        ended();
        0
    }

    #[inline(never)]
    fn uptr_obj_new(local_type_id: u64) -> u64 {
        let v = bpf_obj_new(local_type_id);
        if v.is_null() {
            return 0;
        }
        if load64(v, 0) != 0 {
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
        let m = bpf_refcount_acquire(n);
        bpf_spin_unlock(glock.as_mut_ptr());
        if m.is_null() {
            return 2;
        }
        store64(m, 0, 2);
        0
    }

    #[inline(never)]
    fn refcount_acquire_maybe_null(local_type_id: u64) -> u64 {
        let n = bpf_obj_new(local_type_id);
        let m = bpf_refcount_acquire(n);
        if !m.is_null() {
            bpf_obj_drop(m);
        }
        if !n.is_null() {
            bpf_obj_drop(n);
        }
        0
    }

    #[inline(never)]
    fn refcount_acquire_non_object(context: *const u8) -> u64 {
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
        local_type_id: u64,
        mapval: Option<&mut [u8; 8]>,
    ) -> u64 {
        let tmp = bpf_obj_new(local_type_id);
        if tmp.is_null() {
            return 3;
        }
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
        let m = bpf_refcount_acquire(n);
        bpf_rcu_read_unlock();
        bpf_obj_drop(m);
        0
    }

    #[inline(never)]
    fn rbtree_remove_after_rcu_unlock(
        mapval: Option<&mut [u8; 8]>,
        graph_lock: &mut [u8; 4],
        graph_root: &mut [u8; 16],
    ) -> u64 {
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
        let rb_node = bpf_rbtree_remove(graph_root.as_mut_ptr(), node);
        bpf_spin_unlock(graph_lock.as_mut_ptr());
        if !rb_node.is_null() {
            bpf_obj_drop(rb_node);
        }
        0
    }

    #[inline(never)]
    fn refcount_acquire_after_rcu_unlock(mapval: Option<&mut [u8; 8]>) -> u64 {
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
        let r#ref = bpf_refcount_acquire(node);
        if !r#ref.is_null() {
            bpf_obj_drop(r#ref);
        }
        0
    }

    #[inline(never)]
    fn graph_kptr_after_spin_unlock(
        mapval: Option<&mut [u8; 8]>,
        graph_lock: &mut [u8; 4],
    ) -> u64 {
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
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 1;
        }
        let m = bpf_refcount_acquire(n);
        store64(m, 0, 2);
        bpf_spin_lock(glock.as_mut_ptr());
        bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
        bpf_spin_unlock(glock.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn refcount_acquire_list_node_offset(
        local_type_id: u64,
        lock: &mut [u8; 4],
        head: &mut [u8; 16],
    ) -> u64 {
        let node = bpf_obj_new(local_type_id);
        if node.is_null() {
            return 1;
        }
        bpf_spin_lock(lock.as_mut_ptr());
        bpf_list_push_front(head.as_mut_ptr(), node.wrapping_add(8));
        let list_node = bpf_list_pop_front(head.as_mut_ptr());
        bpf_spin_unlock(lock.as_mut_ptr());
        if list_node.is_null() {
            return 2;
        }
        let base = list_node.wrapping_sub(8);
        let r#ref = bpf_refcount_acquire(list_node);
        if !r#ref.is_null() {
            bpf_obj_drop(r#ref);
        }
        bpf_obj_drop(base);
        0
    }

    #[inline(never)]
    fn rbtree_fail_sleepable_lock_across_rcu(
        local_type_id: u64,
        glock: &mut [u8; 4],
        groot: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 0;
        }
        bpf_rcu_read_lock();
        bpf_spin_lock(glock.as_mut_ptr());
        bpf_rbtree_add(groot.as_mut_ptr(), n.wrapping_add(16), less);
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

/// `__insert_in_tree_and_list` of `progs/refcounted_kptr.c:89`: a new
/// `struct node_data` (`key` 0, `list_data` 8, `r` 16, `l` 48, `ref` 72)
/// refcounted, its second reference written (`key` 123, `list_data` 456),
/// the first added to `root` and the second pushed into `head` under `lock`;
/// -1, -2 or -3 where a step fails, 0 past both.
#[inline(always)]
fn insert_in_tree_and_list(
    head: *mut u8,
    root: *mut u8,
    lock: *mut u8,
    local_type_id: u64,
) -> i64 {
    let n = bpf_obj_new(local_type_id);
    if n.is_null() {
        return -1;
    }
    let m = bpf_refcount_acquire(n);
    store64(m, 0, 123);
    store64(m, 8, 456);
    bpf_spin_lock(lock);
    if bpf_rbtree_add(root, n.wrapping_add(16), less) != 0 {
        bpf_spin_unlock(lock);
        bpf_obj_drop(m);
        return -2;
    }
    bpf_spin_unlock(lock);
    bpf_spin_lock(lock);
    if bpf_list_push_front(head, m.wrapping_add(48)) != 0 {
        bpf_spin_unlock(lock);
        return -3;
    }
    bpf_spin_unlock(lock);
    0
}

/// `__stash_map_insert_tree` of `progs/refcounted_kptr.c:122`: a new
/// `struct node_data` whose `key` takes `val`, refcounted, the first
/// reference swapped into `node` of the slot `idx` of `stashed_nodes` and
/// the second added to `root` under `lock`; -1 to -4 where a step fails.
#[inline(always)]
fn stash_map_insert_tree(
    stashed_nodes: *const u8,
    idx: i32,
    val: i32,
    root: *mut u8,
    lock: *mut u8,
    local_type_id: u64,
) -> i64 {
    let mapval = bpf_map_lookup_elem(stashed_nodes, ptr::from_ref(&idx).cast());
    if mapval.is_null() {
        return -1;
    }
    let n = bpf_obj_new(local_type_id);
    if n.is_null() {
        return -2;
    }
    store64(n, 0, i64::from(val).cast_unsigned());
    let m = bpf_refcount_acquire(n);
    let n = bpf_kptr_xchg(mapval, n);
    if !n.is_null() {
        bpf_obj_drop(n);
        bpf_obj_drop(m);
        return -3;
    }
    bpf_spin_lock(lock);
    if bpf_rbtree_add(root, m.wrapping_add(16), less) != 0 {
        bpf_spin_unlock(lock);
        return -4;
    }
    bpf_spin_unlock(lock);
    0
}

/// `__read_from_tree` of `progs/refcounted_kptr.c:156`: the `key` of the
/// first node of `root` under `lock`, the node removed and dropped where
/// `remove_from_tree` stands; -1 or -2 where a step fails.
#[inline(always)]
fn read_from_tree(root: *mut u8, lock: *mut u8, remove_from_tree: bool) -> i64 {
    bpf_spin_lock(lock);
    let rb = bpf_rbtree_first(root);
    if rb.is_null() {
        bpf_spin_unlock(lock);
        return -1;
    }
    let n = rb.wrapping_sub(16);
    let res = load64(n, 0).cast_signed();
    if !remove_from_tree {
        bpf_spin_unlock(lock);
        return res;
    }
    let rb = bpf_rbtree_remove(root, rb);
    bpf_spin_unlock(lock);
    if rb.is_null() {
        return -2;
    }
    let n = rb.wrapping_sub(16);
    bpf_obj_drop(n);
    res
}

/// `__read_from_list` of `progs/refcounted_kptr.c:189`: the `list_data` of
/// the node popped from the front of `head` under `lock`, the node pushed
/// back, or dropped where `remove_from_list` stands; -1 or -2 where a step
/// fails.
#[inline(always)]
fn read_from_list(head: *mut u8, lock: *mut u8, remove_from_list: bool) -> i64 {
    bpf_spin_lock(lock);
    let l = bpf_list_pop_front(head);
    if l.is_null() {
        bpf_spin_unlock(lock);
        return -1;
    }
    let n = l.wrapping_sub(48);
    let res = load64(n, 8).cast_signed();
    if !remove_from_list && bpf_list_push_back(head, n.wrapping_add(48)) != 0 {
        bpf_spin_unlock(lock);
        return -2;
    }
    bpf_spin_unlock(lock);
    if remove_from_list {
        bpf_obj_drop(n);
    }
    res
}

/// `__read_from_unstash` of `progs/refcounted_kptr.c:222`: the `key` of the
/// node swapped out of the slot `idx` of `stashed_nodes`, dropped; -1 or -2
/// where a step fails.
#[inline(always)]
fn read_from_unstash(stashed_nodes: *const u8, idx: i32) -> i64 {
    let mapval = bpf_map_lookup_elem(stashed_nodes, ptr::from_ref(&idx).cast());
    if mapval.is_null() {
        return -1;
    }
    let n = bpf_kptr_xchg(mapval, ptr::null_mut());
    if n.is_null() {
        return -2;
    }
    let val = load64(n, 0).cast_signed();
    bpf_obj_drop(n);
    val
}

/// `__add_in_list` of `progs/refcounted_kptr.c:415`: a new `struct
/// node_data` pushed into the front of `head` under `lock`, and the second
/// reference `bpf_refcount_acquire` answers for it; null where the
/// allocation fails.
#[inline(always)]
fn add_in_list(head: *mut u8, lock: *mut u8, local_type_id: u64) -> *mut u8 {
    let node_new = bpf_obj_new(local_type_id);
    if node_new.is_null() {
        return ptr::null_mut();
    }
    let node_ref = bpf_refcount_acquire(node_new);
    bpf_spin_lock(lock);
    bpf_list_push_front(head, node_new.wrapping_add(48));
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
                head: &mut [u8; 16],
                root: &mut [u8; 16],
                lock: &mut [u8; 4],
                local_type_id: u64,
            ) -> u64 {
                let head = head.as_mut_ptr();
                let root = root.as_mut_ptr();
                let lock = lock.as_mut_ptr();
                let err = insert_in_tree_and_list(head, root, lock, local_type_id);
                if err != 0 {
                    return err.cast_unsigned();
                }
                let (tree_data, list_data) = if $tree_first {
                    let err = read_from_tree(root, lock, $rem_tree);
                    if err < 0 {
                        return err.cast_unsigned();
                    }
                    let tree_data = err;
                    let err = read_from_list(head, lock, $rem_list);
                    if err < 0 {
                        return err.cast_unsigned();
                    }
                    (tree_data, err)
                } else {
                    let err = read_from_list(head, lock, $rem_list);
                    if err < 0 {
                        return err.cast_unsigned();
                    }
                    let list_data = err;
                    let err = read_from_tree(root, lock, $rem_tree);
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
        head: &mut [u8; 16],
        root: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let root = root.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let err = insert_in_tree_and_list(head, root, lock, local_type_id);
        if err != 0 {
            return err.cast_unsigned();
        }
        let err = read_from_tree(root, lock, true);
        if err < 0 {
            return err.cast_unsigned();
        }
        let list_data = err;
        let err = read_from_tree(root, lock, true);
        if err < 0 {
            return err.cast_unsigned();
        }
        err.wrapping_add(list_data).cast_unsigned()
    }

    #[allow(non_snake_case)]
    #[inline(never)]
    fn insert_double___read_from_list_and_del_head(
        head: &mut [u8; 16],
        root: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let root = root.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let err = insert_in_tree_and_list(head, root, lock, local_type_id);
        if err != 0 {
            return err.cast_unsigned();
        }
        let err = read_from_list(head, lock, true);
        if err < 0 {
            return err.cast_unsigned();
        }
        let list_data = err;
        let err = read_from_list(head, lock, true);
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
                stashed_nodes: *const u8,
                root: &mut [u8; 16],
                lock: &mut [u8; 4],
                local_type_id: u64,
            ) -> u64 {
                let root = root.as_mut_ptr();
                let lock = lock.as_mut_ptr();
                let err = stash_map_insert_tree(
                    stashed_nodes,
                    0,
                    42,
                    root,
                    lock,
                    local_type_id,
                );
                if err != 0 {
                    return err.cast_unsigned();
                }
                let err = read_from_tree(root, lock, $rem_tree);
                if err < 0 {
                    return err.cast_unsigned();
                }
                let tree_data = err;
                let err = read_from_unstash(stashed_nodes, 0);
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

    holds!(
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
    #[inline(never)]
    fn list_empty_test(
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        bpf_spin_lock(lock);
        if !bpf_list_empty(head) {
            bpf_spin_unlock(lock);
            return i64::from(-1_i32).cast_unsigned();
        }
        bpf_spin_unlock(lock);
        let node_new = bpf_obj_new(local_type_id);
        if node_new.is_null() {
            return i64::from(-2_i32).cast_unsigned();
        }
        bpf_spin_lock(lock);
        bpf_list_push_front(head, node_new.wrapping_add(48));
        if bpf_list_empty(head) {
            bpf_spin_unlock(lock);
            return i64::from(-3_i32).cast_unsigned();
        }
        bpf_spin_unlock(lock);
        0
    }

    #[inline(never)]
    fn list_is_edge_test1(
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let mut err: i32 = 0;
        let node_last = add_in_list(head, lock, local_type_id);
        if node_last.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let node_first = add_in_list(head, lock, local_type_id);
        if node_first.is_null() {
            bpf_obj_drop(node_last);
            return i64::from(-2_i32).cast_unsigned();
        }
        bpf_spin_lock(lock);
        'fail: {
            if !bpf_list_is_first(head, node_first.wrapping_add(48)) {
                err = -3;
                break 'fail;
            }
            if !bpf_list_is_last(head, node_last.wrapping_add(48)) {
                err = -4;
            }
        }
        bpf_spin_unlock(lock);
        bpf_obj_drop(node_first);
        bpf_obj_drop(node_last);
        i64::from(err).cast_unsigned()
    }

    #[inline(never)]
    fn list_is_edge_test2(
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let mut err: i64 = 0;
        let a = add_in_list(head, lock, local_type_id);
        if a.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let b = add_in_list(head, lock, local_type_id);
        if b.is_null() {
            bpf_obj_drop(a);
            return i64::from(-2_i32).cast_unsigned();
        }
        bpf_spin_lock(lock);
        'out_unlock: {
            let front = bpf_list_front(head);
            let back = bpf_list_back(head);
            if front.is_null() || back.is_null() {
                err = -3;
                break 'out_unlock;
            }
            if !bpf_list_is_first(head, front) || bpf_list_is_last(head, front)
            {
                err = -4;
                break 'out_unlock;
            }
            if !bpf_list_is_last(head, back) || bpf_list_is_first(head, back) {
                err = -5;
            }
        }
        bpf_spin_unlock(lock);
        bpf_obj_drop(a);
        bpf_obj_drop(b);
        err.cast_unsigned()
    }

    #[inline(never)]
    fn list_is_edge_test3(
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let mut err: i64 = 0;
        let tmp = add_in_list(head, lock, local_type_id);
        if tmp.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        bpf_spin_lock(lock);
        let node = bpf_list_front(head);
        if node.is_null() {
            bpf_spin_unlock(lock);
            bpf_obj_drop(tmp);
            return i64::from(-2_i32).cast_unsigned();
        }
        if !bpf_list_is_first(head, node) || !bpf_list_is_last(head, node) {
            err = -3;
        }
        bpf_spin_unlock(lock);
        bpf_obj_drop(tmp);
        err.cast_unsigned()
    }

    #[inline(never)]
    fn list_del_test1(
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let mut err: i32 = 0;
        let node_last = add_in_list(head, lock, local_type_id);
        if node_last.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let node_first = add_in_list(head, lock, local_type_id);
        if node_first.is_null() {
            bpf_obj_drop(node_last);
            return i64::from(-2_i32).cast_unsigned();
        }
        bpf_spin_lock(lock);
        let bpf_node_last = bpf_list_del(head, node_last.wrapping_add(48));
        let bpf_node_first = bpf_list_del(head, node_first.wrapping_add(48));
        bpf_spin_unlock(lock);
        if bpf_node_first.is_null() {
            err = -3;
        } else {
            bpf_obj_drop(bpf_node_first.wrapping_sub(48));
        }
        if bpf_node_last.is_null() {
            err = -4;
        } else {
            bpf_obj_drop(bpf_node_last.wrapping_sub(48));
        }
        bpf_obj_drop(node_first);
        bpf_obj_drop(node_last);
        i64::from(err).cast_unsigned()
    }

    #[inline(never)]
    fn list_del_test2(
        head: &mut [u8; 16],
        root: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let root = root.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let err = insert_in_tree_and_list(head, root, lock, local_type_id);
        if err != 0 {
            return err.cast_unsigned();
        }
        bpf_spin_lock(lock);
        let rb = bpf_rbtree_first(root);
        if rb.is_null() {
            bpf_spin_unlock(lock);
            return (-4_i64).cast_unsigned();
        }
        let rb = bpf_rbtree_remove(root, rb);
        if rb.is_null() {
            bpf_spin_unlock(lock);
            return (-5_i64).cast_unsigned();
        }
        let n = rb.wrapping_sub(16);
        let l = bpf_list_del(head, n.wrapping_add(48));
        bpf_spin_unlock(lock);
        bpf_obj_drop(n);
        if l.is_null() {
            return (-6_i64).cast_unsigned();
        }
        bpf_obj_drop(l.wrapping_sub(48));
        0
    }

    #[inline(never)]
    fn list_del_test3(
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let err: i64;
        let tmp = add_in_list(head, lock, local_type_id);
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
            if l.is_null() {
                err = -3;
                break 'fail;
            }
            bpf_obj_drop(l.wrapping_sub(48));
            bpf_obj_drop(tmp);
            return 0;
        }
        bpf_obj_drop(tmp);
        err.cast_unsigned()
    }

    #[inline(never)]
    fn list_add_test1(
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let mut err: i64;
        let node_first = add_in_list(head, lock, local_type_id);
        if node_first.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        'fail: {
            let new_node = bpf_obj_new(local_type_id);
            if new_node.is_null() {
                err = -2;
                break 'fail;
            }
            bpf_spin_lock(lock);
            err = i64::from(bpf_list_add(
                head,
                new_node.wrapping_add(48),
                node_first.wrapping_add(48),
            ));
            bpf_spin_unlock(lock);
            if err != 0 {
                err = -3;
            }
        }
        bpf_obj_drop(node_first);
        err.cast_unsigned()
    }

    #[inline(never)]
    fn list_add_test2(
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
    ) -> u64 {
        let head = head.as_mut_ptr();
        let lock = lock.as_mut_ptr();
        let mut err: i64;
        let tmp = add_in_list(head, lock, local_type_id);
        if tmp.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        'fail: {
            let new_node = bpf_obj_new(local_type_id);
            if new_node.is_null() {
                err = -2;
                break 'fail;
            }
            bpf_spin_lock(lock);
            let bpf_node = bpf_list_front(head);
            if bpf_node.is_null() {
                bpf_spin_unlock(lock);
                bpf_obj_drop(new_node);
                err = -3;
                break 'fail;
            }
            err = i64::from(bpf_list_add(
                head,
                new_node.wrapping_add(48),
                bpf_node,
            ));
            bpf_spin_unlock(lock);
            if err != 0 {
                err = -4;
            }
        }
        bpf_obj_drop(tmp);
        err.cast_unsigned()
    }

    holds!(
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
        st: Option<&mut [u8; 24]>,
        local_type_id: u64,
    ) -> u64 {
        let Some(st) = st else {
            return i64::from(-1_i32).cast_unsigned();
        };
        let node = bpf_obj_new(local_type_id);
        if node.is_null() {
            return i64::from(-1_i32).cast_unsigned();
        }
        let st = st.as_mut_ptr();
        bpf_spin_lock(st);
        let ret = bpf_list_push_back(st.wrapping_add(8), node.wrapping_add(48));
        bpf_spin_unlock(st);
        i64::from(ret).cast_unsigned()
    }

    #[inline(never)]
    fn list_del_without_lock_fail(
        head: &mut [u8; 16],
        local_type_id: u64,
    ) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return (-1_i64).cast_unsigned();
        }
        let l = bpf_list_del(head.as_mut_ptr(), n.wrapping_add(48));
        bpf_obj_drop(n);
        if l.is_null() {
            return (-2_i64).cast_unsigned();
        }
        bpf_obj_drop(l.wrapping_sub(48));
        0
    }

    #[inline(never)]
    fn list_add_without_lock_fail(
        head: &mut [u8; 16],
        local_type_id: u64,
    ) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return (-1_i64).cast_unsigned();
        }
        let prev = bpf_obj_new(local_type_id);
        if prev.is_null() {
            bpf_obj_drop(n);
            return (-1_i64).cast_unsigned();
        }
        let err = bpf_list_add(
            head.as_mut_ptr(),
            n.wrapping_add(48),
            prev.wrapping_add(48),
        );
        bpf_obj_drop(prev);
        if err != 0 {
            return (-2_i64).cast_unsigned();
        }
        0
    }

    holds!(list_push_back_uninit_head => [LinuxSafe, XDP]);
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
fn stash_map_empty_xchg(stashed_nodes: *const u8, n: *mut u8, idx: i32) -> i64 {
    let mapval = bpf_map_lookup_elem(stashed_nodes, ptr::from_ref(&idx).cast());
    if mapval.is_null() {
        bpf_obj_drop(n);
        return 1;
    }
    let n = bpf_kptr_xchg(mapval, n);
    if !n.is_null() {
        bpf_obj_drop(n);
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
    let node_new = bpf_obj_new(local_type_id);
    if node_new.is_null() {
        return -1;
    }
    let node_ref = bpf_refcount_acquire(node_new);
    let node_old = bpf_kptr_xchg(node, node_new);
    if !node_old.is_null() {
        bpf_obj_drop(node_old);
        bpf_obj_drop(node_ref);
        return -2;
    }
    bpf_spin_lock(lock);
    bpf_list_push_front(head, node_ref.wrapping_add(48));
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
    #[inline(never)]
    fn rbtree_refcounted_node_ref_escapes(
        local_type_id: u64,
        alock: &mut [u8; 4],
        aroot: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 1;
        }
        bpf_spin_lock(alock.as_mut_ptr());
        bpf_rbtree_add(aroot.as_mut_ptr(), n.wrapping_add(16), less_a);
        let m = bpf_refcount_acquire(n);
        bpf_spin_unlock(alock.as_mut_ptr());
        if m.is_null() {
            return 2;
        }
        store64(m, 0, 2);
        bpf_obj_drop(m);
        0
    }

    #[inline(never)]
    fn rbtree_refcounted_node_ref_escapes_owning_input(
        local_type_id: u64,
        alock: &mut [u8; 4],
        aroot: &mut [u8; 16],
    ) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 1;
        }
        let m = bpf_refcount_acquire(n);
        store64(m, 0, 2);
        bpf_spin_lock(alock.as_mut_ptr());
        bpf_rbtree_add(aroot.as_mut_ptr(), n.wrapping_add(16), less_a);
        bpf_spin_unlock(alock.as_mut_ptr());
        bpf_obj_drop(m);
        0
    }

    #[inline(never)]
    fn refcount_acquire_owning_input_no_null_check(local_type_id: u64) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 1;
        }
        let m = bpf_refcount_acquire(n);
        bpf_obj_drop(m);
        bpf_obj_drop(n);
        0
    }

    #[inline(never)]
    fn refcount_acquire_rcu_map_kptr_null_checked(
        mapval: Option<&mut [u8; 8]>,
    ) -> u64 {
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
        if m.is_null() {
            return 3;
        }
        bpf_obj_drop(m);
        0
    }

    #[inline(never)]
    fn rbtree_wrong_owner_remove_fail_a1(
        stashed_nodes: *const u8,
        local_type_id: u64,
    ) -> u64 {
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 1;
        }
        let m = bpf_refcount_acquire(n);
        if stash_map_empty_xchg(stashed_nodes, n, 0) != 0 {
            bpf_obj_drop(m);
            return 2;
        }
        if stash_map_empty_xchg(stashed_nodes, m, 1) != 0 {
            return 3;
        }
        0
    }

    #[inline(never)]
    fn rbtree_wrong_owner_remove_fail_b(
        mapval: Option<&mut [u8; 8]>,
        block: &mut [u8; 4],
        broot: &mut [u8; 16],
    ) -> u64 {
        let Some(mapval) = mapval else {
            return 1;
        };
        let n = bpf_kptr_xchg(mapval.as_mut_ptr(), ptr::null_mut());
        if n.is_null() {
            return 2;
        }
        bpf_spin_lock(block.as_mut_ptr());
        bpf_rbtree_add(broot.as_mut_ptr(), n.wrapping_add(16), less);
        bpf_spin_unlock(block.as_mut_ptr());
        0
    }

    #[inline(never)]
    fn rbtree_wrong_owner_remove_fail_a2(
        mapval: Option<&mut [u8; 8]>,
        lock: &mut [u8; 4],
        root: &mut [u8; 16],
        head: &mut [u8; 16],
    ) -> u64 {
        let Some(mapval) = mapval else {
            return 1;
        };
        let m = bpf_kptr_xchg(mapval.as_mut_ptr(), ptr::null_mut());
        if m.is_null() {
            return 2;
        }
        bpf_spin_lock(lock.as_mut_ptr());
        bpf_list_push_back(head.as_mut_ptr(), m.wrapping_add(48));
        let res = bpf_rbtree_remove(root.as_mut_ptr(), m.wrapping_add(16));
        bpf_spin_unlock(lock.as_mut_ptr());
        if !res.is_null() {
            bpf_obj_drop(res.wrapping_sub(16));
            return 3;
        }
        0
    }

    #[inline(never)]
    fn rbtree_sleepable_rcu(
        local_type_id: u64,
        lock: &mut [u8; 4],
        root: &mut [u8; 16],
    ) -> u64 {
        let mut m = ptr::null_mut();
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 0;
        }
        let root = root.as_mut_ptr();
        bpf_rcu_read_lock();
        bpf_spin_lock(lock.as_mut_ptr());
        bpf_rbtree_add(root, n.wrapping_add(16), less);
        'err_out: {
            let rb = bpf_rbtree_first(root);
            if rb.is_null() {
                break 'err_out;
            }
            let rb = bpf_rbtree_remove(root, rb);
            if rb.is_null() {
                break 'err_out;
            }
            m = rb.wrapping_sub(16);
        }
        bpf_spin_unlock(lock.as_mut_ptr());
        bpf_rcu_read_unlock();
        if !m.is_null() {
            bpf_obj_drop(m);
        }
        0
    }

    #[inline(never)]
    fn rbtree_sleepable_rcu_no_explicit_rcu_lock(
        local_type_id: u64,
        lock: &mut [u8; 4],
        root: &mut [u8; 16],
    ) -> u64 {
        let mut m = ptr::null_mut();
        let n = bpf_obj_new(local_type_id);
        if n.is_null() {
            return 0;
        }
        let root = root.as_mut_ptr();
        bpf_spin_lock(lock.as_mut_ptr());
        bpf_rbtree_add(root, n.wrapping_add(16), less);
        'err_out: {
            let rb = bpf_rbtree_first(root);
            if rb.is_null() {
                break 'err_out;
            }
            let rb = bpf_rbtree_remove(root, rb);
            if rb.is_null() {
                break 'err_out;
            }
            m = rb.wrapping_sub(16);
        }
        bpf_spin_unlock(lock.as_mut_ptr());
        if !m.is_null() {
            bpf_obj_drop(m);
        }
        0
    }

    #[inline(never)]
    fn percpu_hash_refcount_leak(
        percpu_hash: *const u8,
        head: &mut [u8; 16],
        lock: &mut [u8; 4],
        local_type_id: u64,
        r#ref: &mut u64,
    ) -> u64 {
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
    fn clear_percpu_hash_kptr(percpu_hash: *const u8, r#ref: &u64) -> u64 {
        let key: i32 = 0;
        let v = bpf_map_lookup_percpu_elem(
            percpu_hash,
            ptr::from_ref(&key).cast(),
            0,
        );
        if v.is_null() {
            return 0;
        }
        let n = bpf_kptr_xchg(v, ptr::null_mut());
        if n.is_null() {
            return 0;
        }
        bpf_obj_drop(n);
        i64::from(probe_read_refcount(r#ref)).cast_unsigned()
    }

    #[inline(never)]
    fn check_percpu_hash_refcount(r#ref: &u64) -> u64 {
        i64::from(probe_read_refcount(r#ref)).cast_unsigned()
    }

    holds!(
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
        check_percpu_hash_refcount,
        => [LinuxSafe, XDP]
    );
};
