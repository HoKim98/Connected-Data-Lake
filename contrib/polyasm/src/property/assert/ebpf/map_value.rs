//! Map values: the bytes of the value `bpf_map_lookup_elem` answers, the
//! null check before the first access, the constant and variable offsets
//! the kernel bounds inside `value_size`, the read-only and write-only
//! maps, the pointer arithmetic it admits on a value pointer, the global
//! variables a program addresses as map values, and the array lookups it
//! holds non-null before any check.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_array_access.c`: `an_array_with_a_constant_1`,
//!   `an_array_with_a_register_1`, `an_array_with_a_variable_1`,
//!   `array_with_a_signed_variable`, `an_array_with_a_constant_2`,
//!   `an_array_with_a_register_2`, `an_array_with_a_variable_2`,
//!   `array_with_no_floor_check`, `with_a_invalid_max_check_1`,
//!   `with_a_invalid_max_check_2`, `a_read_only_array_1_1`,
//!   `a_read_only_array_2_1`, `a_read_only_array_1_2`, `a_read_only_array_2_2`,
//!   `a_write_only_array_1_1`, `a_write_only_array_2_1`,
//!   `a_write_only_array_1_2`, `a_write_only_array_2_2`,
//!   `an_array_with_a_constant_no_nullness`,
//!   `multiple_array_with_a_constant_no_nullness`,
//!   `an_array_with_a_32bit_constant_0_no_nullness`,
//!   `a_pcpu_array_with_a_constant_no_nullness`,
//!   `an_array_with_a_constant_no_nullness_out_of_bounds`,
//!   `an_array_with_a_constant_too_small`, `an_array_with_a_constant_too_big`,
//!   `mixed_const_and_non_const_key_lookup`, `key_lookup_at_invalid_fp`,
//!   `non_stack_key_lookup`, `doesnt_reject_irrelevant_maps`.
//! - `progs/verifier_value.c`: `store_of_cleared_call_register`,
//!   `element_value_with_unaligned_store`, `element_value_with_unaligned_load`,
//!   `is_preserved_across_register_spilling`.
//! - `progs/verifier_value_or_null.c`: `share_map_lookup_elem_result`,
//!   `map_value_or_null_1`, `map_value_or_null_2`, `map_value_or_null_3`,
//!   `multiple_map_lookup_elem_calls`, `with_2nd_lookup_in_branch`,
//!   `map_access_from_else_condition`, `lookup_and_null_branch_prediction`,
//!   `null_check_ids_in_regsafe`.
//! - `progs/verifier_value_ptr_arith.c`: `value_ptr_unknown_vs_const`,
//!   `value_ptr_const_vs_unknown`, `ptr_const_vs_const_ne`,
//!   `ptr_const_vs_const_eq`, `ptr_unknown_vs_unknown_eq`,
//!   `ptr_unknown_vs_unknown_lt`, `ptr_unknown_vs_unknown_gt`,
//!   `value_ptr_from_different_maps`, `known_scalar_from_different_maps`,
//!   `maps_but_same_value_properties`, `value_pointer_and_scalar_1`,
//!   `value_pointer_and_scalar_2`, `alu_with_different_scalars_1` to
//!   `alu_with_different_scalars_3`, `upper_oob_arith_test_1` to
//!   `upper_oob_arith_test_3`, `lower_oob_arith_test_1` to
//!   `lower_oob_arith_test_3`, `access_known_scalar_value_ptr_1`,
//!   `value_ptr_known_scalar_1`, `value_ptr_known_scalar_2_1`,
//!   `value_ptr_known_scalar_3` to `value_ptr_known_scalar_6`,
//!   `value_ptr_n_known_scalar`, `unknown_scalar_value_ptr_1` to
//!   `unknown_scalar_value_ptr_4`, `value_ptr_unknown_scalar_1`,
//!   `value_ptr_unknown_scalar_2_1`, `value_ptr_unknown_scalar_3`,
//!   `access_value_ptr_value_ptr_1`, `access_known_scalar_value_ptr_2`,
//!   `access_value_ptr_known_scalar`, `value_ptr_known_scalar_2_2`,
//!   `access_unknown_scalar_value_ptr`, `access_value_ptr_unknown_scalar`,
//!   `value_ptr_unknown_scalar_2_2`, `access_value_ptr_value_ptr_2`,
//!   `to_leak_tainted_dst_reg`, `_32bit_pkt_ptr_scalar`,
//!   `_32bit_scalar_pkt_ptr`.
//! - `progs/verifier_value_illegal_alu.c`: `value_illegal_alu_op_1` to
//!   `value_illegal_alu_op_5`, `map_ptr_illegal_alu_op`,
//!   `flow_keys_illegal_variable_offset_alu`, `bad_offset_divx`,
//!   `bad_offset_modk`, `bad_offset_addx`, `bad_offset_divx2`,
//!   `bad_offset_modk2`, `bad_offset_addx2`.
//! - `progs/verifier_map_ret_val.c`: `map_fd_for_function_call`,
//!   `check_return_value_before_access`,
//!   `access_memory_with_incorrect_alignment_1`,
//!   `access_memory_with_incorrect_alignment_2`.
//! - `progs/verifier_map_lookup_refine.c`: `mapofmaps_value_as_kfunc_mem_buf`,
//!   `mapofmaps_value_as_helper_mem_buf`,
//!   `mapofmaps_value_as_helper_fixed_mem`.
//! - `progs/verifier_const.c`: `tcx1` to `tcx7`, `bprm`.
//! - `progs/test_global_percpu_data.c`: the auxiliary programs
//!   `update_percpu_data` and `dump_percpu_data`; `verifier_strncmp`,
//!   `verifier_snprintf`.
//! - `verifier/direct_value_access.c`: "direct map access, write test 1" to
//!   "write test 20", "direct map access, invalid insn test 1" to "invalid insn
//!   test 9".
//! - `verifier/scale.c`: "scale: scale test 1", "scale: scale test 2".
//! - `prog_tests/global_data_init.c`: `global_percpu_data/rdonly_direct_read`,
//!   `global_percpu_data/rdonly_direct_write`.
//! - `progs/test_global_data.c`, with the verdict `prog_tests/global_data.c`
//!   states on its load: `load_static_data`.
//! - `progs/test_global_map_resize.c`, with the verdicts
//!   `prog_tests/global_map_resize.c` states on `test_global_map_resize__load`
//!   in the subtests `global_map_resize_bss` and `global_map_resize_data`:
//!   `bss_array_sum`, `data_array_sum`, `test_1`.
//! - `progs/test_rdonly_maps.c`, with the verdict `prog_tests/rdonly_maps.c`
//!   states on `bpf_object__load`: `skip_loop`, `part_loop`, `full_loop`.
//! - `progs/test_map_init.c`, with the verdict `prog_tests/map_init.c` states
//!   on `test_map_init__load`: `sysenter_getpgid`.
//! - `progs/test_hash_large_key.c`, with the verdict
//!   `prog_tests/hash_large_key.c` states on its `__open_and_load`:
//!   `bpf_hash_large_key_test`.
//! - `progs/test_lookup_and_delete.c`, with the verdict
//!   `prog_tests/lookup_and_delete.c` states on its `__load`:
//!   `bpf_lookup_and_delete_test`.
//! - `progs/test_map_lookup_percpu_elem.c`, with the verdict
//!   `prog_tests/map_lookup_percpu_elem.c` states on its `__load`:
//!   `sysenter_getuid` with its callback `read_percpu_elem_callback`.
//! - `progs/htab_update.c`, with the verdict `prog_tests/htab_update.c` states
//!   on `htab_update__load`: `bpf_obj_cancel_fields`.
//! - `progs/test_mmap.c`, with the verdict `prog_tests/mmap.c` states on
//!   `test_mmap__load`: `test_mmap`.
//! - `progs/test_skeleton.c`, with the verdict `prog_tests/skeleton.c` states
//!   on `test_skeleton__load`: `handler`.
//! - `progs/test_subskeleton.c`, `progs/test_subskeleton_lib.c` and
//!   `progs/test_subskeleton_lib2.c` (globals and a map alone), linked into one
//!   object, with the verdict `prog_tests/subskeleton.c` states on
//!   `test_subskeleton__load` and `bpf_object__load`: `handler1`,
//!   `lib_perf_handler` and the global function `lib_routine`.
//! - `progs/linked_vars1.c` and `progs/linked_vars2.c`, linked into one object,
//!   with the verdict `prog_tests/linked_vars.c` states on `linked_vars__load`:
//!   `handler1`, `handler2`.
//! - `progs/test_static_linked1.c` and `progs/test_static_linked2.c`, linked
//!   into one object, with the verdict `prog_tests/static_linked.c` states on
//!   `test_static_linked__load`: `handler1`, `handler2`.
//! - `progs/linked_maps1.c` and `progs/linked_maps2.c`, linked into one object,
//!   with the verdict `prog_tests/linked_maps.c` states on
//!   `linked_maps__open_and_load`: `handler_enter1`, `handler_exit1`,
//!   `handler_enter2`, `handler_exit2`.
//! - `progs/lru_bug.c`, with the verdict `prog_tests/lru_bug.c` states on
//!   `lru_bug__open_and_load`: `printk`, `nanosleep`.
//! - `progs/set_global_vars.c`, with the verdicts `prog_tests/test_veristat.c`
//!   states on the `veristat` loads of its subtests
//!   `test_set_global_vars_succeeds` and
//!   `test_set_global_vars_from_file_succeeds`: `test_set_globals`, once per
//!   setting of its `.rodata` globals.
//! - `progs/bloom_filter_map.c`, with the verdict
//!   `prog_tests/bloom_filter_map.c` states on
//!   `bloom_filter_map__open_and_load`: `inner_map`, `check_bloom`, with their
//!   callback `check_elem`.
//! - `progs/test_queue_map.c` and `progs/test_stack_map.c` (the program of
//!   `progs/test_queue_stack_map.h`), with the verdicts
//!   `prog_tests/queue_stack_map.c` states on `bpf_prog_test_load`: `_test` of
//!   each object.
//! - `progs/test_map_ops.c`, with the verdict `prog_tests/map_ops.c` states on
//!   `test_map_ops__load`: `map_update`, `map_delete`, `map_push`, `map_pop`,
//!   `map_peek`, `map_for_each_pass`, `map_for_each_fail`.
//! - `progs/test_pe_preserve_elems.c`, with the verdict
//!   `prog_tests/pe_preserve_elems.c` states on
//!   `test_pe_preserve_elems__open_and_load`: `read_array_1`, `read_array_2`.
//! - `progs/test_btf_newkv.c` and `progs/test_btf_nokv.c`, with the verdicts
//!   the `file_tests[]` of `prog_tests/btf.c` state on `bpf_object__load`:
//!   `_dummy_tracepoint` of each object, with its global functions
//!   `test_long_fname_1` and `test_long_fname_2`.
//! - `progs/test_obj_id.c`, with the verdict `prog_tests/bpf_obj_id.c` states
//!   on `bpf_prog_test_load`: `test_obj_id`.
//! - `progs/htab_reuse.c` holds two hash maps and zero programs:
//!   `prog_tests/htab_reuse.c` loads it for the maps alone.
//! - `progs/test_pinning.c` and `progs/test_pinning_invalid.c` hold maps and
//!   zero programs: `prog_tests/pinning.c` loads the first for its pinned maps
//!   and opens the second for the `-EINVAL` libbpf answers at its pinning value
//!   2. `progs/test_pinning_htab.c` (`prog_tests/pinning_htab.c`),
//!   `progs/test_pinning_devmap.c` (`prog_tests/pinning_devmap_reuse.c`),
//!   `progs/priv_map.c` (`prog_tests/token.c`) and `progs/lpm_trie_map.c`
//!   (`benchs/bench_lpm_trie_map.c`) hold maps and zero programs, loaded for
//!   the maps alone.
//! - `progs/rhash.c`, with the verdict `prog_tests/rhash.c` states on
//!   `rhash__load` for each program it runs: `test_rhash_lookup_update`,
//!   `test_rhash_update_delete`, `test_rhash_update_elements`,
//!   `test_rhash_update_exist`, `test_rhash_update_any`,
//!   `test_rhash_noexist_duplicate`, `test_rhash_delete_nonexistent`,
//!   `test_rhash_kptr_update`, `test_rhash_kptr_delete`.
//! - `progs/metadata_unused.c` and `progs/metadata_used.c`, with the verdicts
//!   `prog_tests/metadata.c` states on their `__open_and_load`: `prog` of each
//!   object.
//! - The map benchmarks, with the verdict the `benchs/*.c` file states on the
//!   load of each (`exit(1)` past a load that fails), at the default settings
//!   of the benchmark: `progs/bpf_hashmap_lookup.c`
//!   (`benchs/bench_bpf_hashmap_lookup.c`): `benchmark`;
//!   `progs/bpf_hashmap_full_update_bench.c`
//!   (`benchs/bench_bpf_hashmap_full_update.c`): `benchmark`;
//!   `progs/bloom_filter_bench.c` (`benchs/bench_bloom_filter_map.c`):
//!   `bloom_lookup`, `bloom_update`, `bloom_hashmap_lookup`, under each of its
//!   three `.rodata` settings (`hashmap_use_bloom`, `count_false_hits`: false
//!   false, true false, true true); `progs/htab_mem_bench.c`
//!   (`benchs/bench_htab_mem.c`): `overwrite`, `batch_add_batch_del`,
//!   `add_only`, `del_only`; `progs/lpm_trie_bench.c`
//!   (`benchs/bench_lpm_trie_map.c`): `trie_free_entry`, `trie_free_exit`,
//!   `run_bench`; `progs/local_storage_bench.c`
//!   (`benchs/bench_local_storage.c`): `get_local`, under each of its three
//!   `.rodata` settings (`use_hashmap`, `interleave`: 1 0, 0 0, 0 1).
//! - `test_lru_map.c`, the runner of the LRU maps, with the verdict it states
//!   through `assert(!bpf_map_lookup_elem_with_ref_bit(...))` on the program it
//!   loads for each lookup: `bpf_map_lookup_elem_with_ref_bit`.

use core::ptr;
use core::{
    mem::MaybeUninit,
    sync::atomic::{AtomicU64, Ordering::SeqCst},
};

use super::*;

/// `progs/verifier_array_access.c:52` to `:132`, the valid accesses into the
/// 48-byte value of `map_hash_48b` (`struct test_val`: `index` and 11 `int`
/// of `foo`) "with a constant", "with a register", "with a variable" and
/// "with a signed variable": an 8-byte store of `offsetof(struct test_val,
/// foo)` (4) at offset 0, at `4 << 2`, at `index << 2` past `index < 11`,
/// and at `w1 << 2` past the signed checks `w1 s> -1` and `11 s> r1`; each
/// program returns the value pointer. `__success __failure_unpriv
/// __msg_unpriv("R0 leaks addr") __retval(0)`: the kernel ends each load
/// for the unprivileged loader.
///
/// The unprivileged loader reads as `an_array_with_a_constant_1_unprivileged`,
/// `an_array_with_a_register_1_unprivileged`,
/// `an_array_with_a_variable_1_unprivileged` and
/// `array_with_a_signed_variable_unprivileged`: the kernel ends the loads for
/// it.
const _: () = {
    #[inline(never)]
    fn an_array_with_a_constant_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn an_array_with_a_constant_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn an_array_with_a_register_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1: u64 = 4;
        r1 <<= 2;
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn an_array_with_a_register_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1: u64 = 4;
        r1 <<= 2;
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn an_array_with_a_variable_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1 = load32(r0, 0);
        if r1 >= 11 {
            return address(r0);
        }
        r1 <<= 2;
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn an_array_with_a_variable_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1 = load32(r0, 0);
        if r1 >= 11 {
            return address(r0);
        }
        r1 <<= 2;
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn array_with_a_signed_variable(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1 = load32(r0, 0);
        if low32(r1).cast_signed() <= 0xffffffff_u32.cast_signed() {
            r1 = u64::from(0_u32);
        }
        let r2 = u64::from(11_u32);
        if r2.cast_signed() <= r1.cast_signed() {
            r1 = u64::from(0_u32);
        }
        r1 = u64::from(low32(r1) << 2);
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn array_with_a_signed_variable_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1 = load32(r0, 0);
        if low32(r1).cast_signed() <= 0xffffffff_u32.cast_signed() {
            r1 = u64::from(0_u32);
        }
        let r2 = u64::from(11_u32);
        if r2.cast_signed() <= r1.cast_signed() {
            r1 = u64::from(0_u32);
        }
        r1 = u64::from(low32(r1) << 2);
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    pending!(
        an_array_with_a_constant_1,
        an_array_with_a_register_1,
        an_array_with_a_variable_1,
        array_with_a_signed_variable,
        => [LinuxSafe, XDP]
    );
    breaks!(
        an_array_with_a_constant_1_unprivileged,
        an_array_with_a_register_1_unprivileged,
        an_array_with_a_variable_1_unprivileged,
        array_with_a_signed_variable_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_array_access.c:165` to `:280`, the invalid accesses into
/// the 48-byte value "with a constant", "with a register", "with a
/// variable", "with no floor check" and "with a invalid max check": the
/// 8-byte store lands at offset `(11 + 1) << 2` (48), at `(11 + 1) << 2`
/// through a register, at `index << 2` unchecked, at `w1 << 2` past the
/// signed check `11 s> r1` of the 8-byte `index` alone, and at `w1 << 2`
/// past `12 > r1` (44). `__failure` with `__msg("invalid access to map
/// value, value_size=48 off=48 size=8")`, `__msg("R0 min value is outside
/// of the allowed memory range")`, `__msg("R0 unbounded memory access, make
/// sure to bounds check any such access")`, `__msg("R0 unbounded memory
/// access")` and `__msg("invalid access to map value, value_size=48 off=44
/// size=8")`, each with `__failure_unpriv`: the kernel ends each load.
///
/// The unprivileged loader reads as `an_array_with_a_constant_2_unprivileged`,
/// `an_array_with_a_register_2_unprivileged`,
/// `an_array_with_a_variable_2_unprivileged`,
/// `array_with_no_floor_check_unprivileged` and
/// `with_a_invalid_max_check_1_unprivileged`: the kernel ends the loads for it.
const _: () = {
    #[inline(never)]
    fn an_array_with_a_constant_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        let r1: u64 = 4;
        store64(r0, (11 + 1) << 2, r1);
        address(r0)
    }

    #[inline(never)]
    fn an_array_with_a_constant_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        let r1: u64 = 4;
        store64(r0, (11 + 1) << 2, r1);
        address(r0)
    }

    #[inline(never)]
    fn an_array_with_a_register_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1: u64 = 11 + 1;
        r1 <<= 2;
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn an_array_with_a_register_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1: u64 = 11 + 1;
        r1 <<= 2;
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn an_array_with_a_variable_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1 = load32(r0, 0);
        r1 <<= 2;
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn an_array_with_a_variable_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1 = load32(r0, 0);
        r1 <<= 2;
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn array_with_no_floor_check(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1 = load64(r0, 0);
        let r2 = u64::from(11_u32);
        if r2.cast_signed() <= r1.cast_signed() {
            r1 = u64::from(0_u32);
        }
        r1 = u64::from(low32(r1) << 2);
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn array_with_no_floor_check_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1 = load64(r0, 0);
        let r2 = u64::from(11_u32);
        if r2.cast_signed() <= r1.cast_signed() {
            r1 = u64::from(0_u32);
        }
        r1 = u64::from(low32(r1) << 2);
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn with_a_invalid_max_check_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1 = load32(r0, 0);
        let r2 = u64::from(11_u32 + 1);
        if r2 <= r1 {
            r1 = u64::from(0_u32);
        }
        r1 = u64::from(low32(r1) << 2);
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn with_a_invalid_max_check_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1 = load32(r0, 0);
        let r2 = u64::from(11_u32 + 1);
        if r2 <= r1 {
            r1 = u64::from(0_u32);
        }
        r1 = u64::from(low32(r1) << 2);
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    breaks!(
        an_array_with_a_constant_2,
        an_array_with_a_constant_2_unprivileged,
        an_array_with_a_register_2,
        an_array_with_a_register_2_unprivileged,
        an_array_with_a_variable_2,
        an_array_with_a_variable_2_unprivileged,
        array_with_no_floor_check,
        array_with_no_floor_check_unprivileged,
        with_a_invalid_max_check_1,
        with_a_invalid_max_check_1_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_array_access.c:312`, `with_a_invalid_max_check_2`
/// ("invalid map access into an array with a invalid max check"): two
/// lookups of the 48-byte `map_hash_48b`, and `r0 += r8` adds the first value
/// pointer to the second before a 4-byte load at `foo`. `__failure
/// __msg("R0 pointer += pointer") __failure_unpriv`: the kernel ends the
/// load for both loaders.
///
/// The unprivileged loader reads as `with_a_invalid_max_check_2_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn with_a_invalid_max_check_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value_1: Option<&mut [u8; 48]>,
        value_2: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value_1) = value_1 else {
            return 0;
        };
        let r8 = value_1.as_mut_ptr();
        let _key: u64 = 0;
        let Some(value_2) = value_2 else {
            return 0;
        };
        let mut r0 = value_2.as_mut_ptr();
        r0 = r0.wrapping_add(offset(address(r8)));
        load32(r0, 4)
    }

    #[inline(never)]
    fn with_a_invalid_max_check_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value_1: Option<&mut [u8; 48]>,
        value_2: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value_1) = value_1 else {
            return 0;
        };
        let r8 = value_1.as_mut_ptr();
        let _key: u64 = 0;
        let Some(value_2) = value_2 else {
            return 0;
        };
        let mut r0 = value_2.as_mut_ptr();
        r0 = r0.wrapping_add(offset(address(r8)));
        load32(r0, 4)
    }

    breaks!(
        with_a_invalid_max_check_2,
        with_a_invalid_max_check_2_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_array_access.c:345` to `:416`, the read-only array
/// (`BPF_F_RDONLY_PROG`): a 4-byte load of `index` (the loader stores 28),
/// and `bpf_csum_diff` over its first 4 bytes, read the value ("valid read
/// map access into a read-only array 1" and "2"); an 8-byte store of 42,
/// and `bpf_skb_load_bytes` writing 8 bytes into it, write the value
/// ("invalid write map access into a read-only array 1" and "2").
/// `__success __success_unpriv __retval(28)`, `SEC("tc") __success
/// __retval(65507)`, `__failure __msg("write into map forbidden")
/// __failure_unpriv` and `SEC("tc") __failure __msg("write into map
/// forbidden")`: the kernel loads the two reads and ends the load of the two
/// writes.
///
/// The unprivileged loader reads as `a_read_only_array_1_1_unprivileged` and
/// `a_read_only_array_1_2_unprivileged`: the kernel loads
/// `a_read_only_array_1_1` and ends `a_read_only_array_1_2` for it.
const _: () = {
    #[inline(never)]
    fn a_read_only_array_1_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        load32(r0, 0)
    }

    #[inline(never)]
    fn a_read_only_array_1_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        load32(r0, 0)
    }

    #[inline(never)]
    fn a_read_only_array_2_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r1 = value.as_ptr();
        let r2: u64 = 4;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            u64::from(low32(r2)),
            core::ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    #[inline(never)]
    fn a_read_only_array_1_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr().cast_mut();
        let r1: u64 = 42;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn a_read_only_array_1_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr().cast_mut();
        let r1: u64 = 42;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn a_read_only_array_2_2(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let r6 = skb;
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr().cast_mut();
        let r1 = r6;
        let r2: u64 = 0;
        let r3 = r0;
        let r4: u64 = 8;
        bpf_skb_load_bytes(r1, u64::from(low32(r2)), r3, u64::from(low32(r4)))
    }

    holds!(
        a_read_only_array_1_1,
        a_read_only_array_1_1_unprivileged,
        a_read_only_array_2_1,
        => [LinuxSafe, XDP]
    );
    breaks!(
        a_read_only_array_1_2,
        a_read_only_array_1_2_unprivileged,
        a_read_only_array_2_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_array_access.c:443` to `:515`, the write-only array
/// (`BPF_F_WRONLY_PROG`): an 8-byte store of 42 before `r0 = 1`, and
/// `bpf_skb_load_bytes` writing 8 bytes into the value, write it ("valid
/// write map access into a write-only array 1" and "2"); an 8-byte load,
/// and `bpf_csum_diff` over 4 bytes, read it ("invalid read map access into
/// a write-only array 1" and "2"). `__success __success_unpriv
/// __retval(1)`, `SEC("tc") __success __retval(0)`, `__failure __msg("read
/// from map forbidden") __failure_unpriv` and `SEC("tc") __failure
/// __msg("read from map forbidden")`: the kernel loads the two writes and
/// ends the load of the two reads.
///
/// The unprivileged loader reads as `a_write_only_array_1_1_unprivileged` and
/// `a_write_only_array_1_2_unprivileged`: the kernel loads
/// `a_write_only_array_1_1` and ends `a_write_only_array_1_2` for it.
const _: () = {
    #[inline(never)]
    fn a_write_only_array_1_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut MaybeUninit<[u8; 48]>>,
    ) -> u64 {
        let _key: u64 = 0;
        if let Some(value) = value {
            let r0 = value.as_mut_ptr().cast::<u8>();
            let r1: u64 = 42;
            store64(r0, 0, r1);
        }
        1
    }

    #[inline(never)]
    fn a_write_only_array_1_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut MaybeUninit<[u8; 48]>>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        if let Some(value) = value {
            let r0 = value.as_mut_ptr().cast::<u8>();
            let r1: u64 = 42;
            store64(r0, 0, r1);
        }
        1
    }

    #[inline(never)]
    fn a_write_only_array_2_1(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut MaybeUninit<[u8; 48]>>,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let r6 = skb;
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr().cast::<u8>();
        let r1 = r6;
        let r2: u64 = 0;
        let r3 = r0;
        let r4: u64 = 8;
        bpf_skb_load_bytes(r1, u64::from(low32(r2)), r3, u64::from(low32(r4)))
    }

    #[inline(never)]
    fn a_write_only_array_1_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut MaybeUninit<[u8; 48]>>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr().cast::<u8>();
        load64(r0, 0)
    }

    #[inline(never)]
    fn a_write_only_array_1_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut MaybeUninit<[u8; 48]>>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr().cast::<u8>();
        load64(r0, 0)
    }

    #[inline(never)]
    fn a_write_only_array_2_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut MaybeUninit<[u8; 48]>>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r1 = value.as_mut_ptr().cast::<u8>();
        let r2: u64 = 4;
        let r3: u64 = 0;
        let r4: u64 = 0;
        let r5: u64 = 0;
        bpf_csum_diff(
            r1,
            u64::from(low32(r2)),
            core::ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }

    holds!(a_write_only_array_2_1 => [LinuxSafe, XDP]);
    pending!(
        a_write_only_array_1_1,
        a_write_only_array_1_1_unprivileged,
        => [LinuxSafe, XDP]
    );
    breaks!(
        a_write_only_array_1_2,
        a_write_only_array_1_2_unprivileged,
        a_write_only_array_2_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_array_access.c:542` to `:611`, the array lookups at a
/// constant key before any null check ("valid map access into an array
/// using constant without nullness", "valid multiple map access ...",
/// "... natural aligned 32-bit constant 0 ...", "... into a pcpu array
/// ..."): the key 1 (or 1 and 0) of the 2-entry array or per-CPU array
/// stays below `max_entries`, so the kernel holds the answer non-null; each
/// program stores `offsetof(struct test_val, foo)` (4) into `index` and
/// returns it (or the sum). `__success __retval(4)`, `__retval(8)` with the
/// `mark_precise` lines of the key slot: the kernel loads each program.
const _: () = {
    static MAP_ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 48, 2, 0);
    static MAP_ARRAY_PCPU: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 48, 2, 0);

    #[inline(never)]
    fn an_array_with_a_constant_no_nullness(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_array = &raw const MAP_ARRAY;
        let key: u32 = 1;
        let val = bpf_map_lookup_elem(map_array, (&raw const key).cast());
        store32(val, 0, 4);
        load32(val, 0)
    }

    #[inline(never)]
    fn multiple_array_with_a_constant_no_nullness(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_array = &raw const MAP_ARRAY;
        let key: u32 = 1;
        let key2: u32 = 0;
        let val = bpf_map_lookup_elem(map_array, (&raw const key).cast());
        store32(val, 0, 4);
        let val2 = bpf_map_lookup_elem(map_array, (&raw const key2).cast());
        store32(val2, 0, 4);
        load32(val, 0).wrapping_add(load32(val2, 0))
    }

    #[inline(never)]
    fn an_array_with_a_32bit_constant_0_no_nullness(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_array = &raw const MAP_ARRAY;
        let key: u32 = 0;
        let val = bpf_map_lookup_elem(map_array, (&raw const key).cast());
        store32(val, 0, 4);
        load32(val, 0)
    }

    #[inline(never)]
    fn a_pcpu_array_with_a_constant_no_nullness(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_array_pcpu = &raw const MAP_ARRAY_PCPU;
        let key: u32 = 1;
        let val = bpf_map_lookup_elem(map_array_pcpu, (&raw const key).cast());
        store32(val, 0, 4);
        load32(val, 0)
    }

    holds!(
        an_array_with_a_constant_no_nullness,
        multiple_array_with_a_constant_no_nullness,
        an_array_with_a_32bit_constant_0_no_nullness,
        a_pcpu_array_with_a_constant_no_nullness,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_array_access.c:611` to `:702`, the lookups the kernel
/// keeps maybe-null ("invalid map access into an array using constant
/// without nullness", "... using constant smaller than key_size", "...
/// using constant larger than key_size", "invalid elided lookup using const
/// and non-const key", `key_lookup_at_invalid_fp`, "invalid elided lookup
/// using non-stack key"): the key 3 past the 2 entries, a key whose low
/// byte alone the program writes over data, an 8-byte key of 1, a random
/// key, a key at `r10 + 4096`, and a key in the global `global_key`; each
/// program accesses the answer before any null check. `__failure __msg("R0
/// invalid mem access 'map_value_or_null'")`, and `__msg("invalid read from
/// stack R2 off=4096 size=4")` for the fifth: the kernel ends each load.
const _: () = {
    static MAP_ARRAY: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 48, 2, 0);

    #[inline(never)]
    fn an_array_with_a_constant_no_nullness_out_of_bounds(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_array = &raw const MAP_ARRAY;
        let key: u32 = 3;
        let val = bpf_map_lookup_elem(map_array, (&raw const key).cast());
        store32(val, 0, 4);
        load32(val, 0)
    }

    #[inline(never)]
    fn an_array_with_a_constant_too_small(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_array = &raw const MAP_ARRAY;
        let mut key = MaybeUninit::<u32>::uninit();
        let key = key.as_mut_ptr().cast::<u8>();
        bpf_probe_read_user(key, 4, core::ptr::null());
        store8(key, 0, 1);
        let val = bpf_map_lookup_elem(map_array, key);
        store32(val, 0, 4);
        load32(val, 0)
    }

    #[inline(never)]
    fn an_array_with_a_constant_too_big(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_array = &raw const MAP_ARRAY;
        let key: u64 = 1;
        let val = bpf_map_lookup_elem(map_array, (&raw const key).cast());
        store32(val, 0, 4);
        load32(val, 0)
    }

    #[inline(never)]
    fn mixed_const_and_non_const_key_lookup(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        random: u32,
    ) -> u64 {
        let map_array = &raw const MAP_ARRAY;
        let rand = random;
        let key: u32 = if rand > 42 { 1 } else { rand };
        let val = bpf_map_lookup_elem(map_array, (&raw const key).cast());
        load32(val, 0)
    }

    #[inline(never)]
    fn key_lookup_at_invalid_fp(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_array = &raw const MAP_ARRAY;
        let frame = [0_u8; 8];
        let mut r2 = frame.as_ptr().wrapping_add(8);
        r2 = r2.wrapping_add(4096);
        let r0 = bpf_map_lookup_elem(map_array, r2);
        load64(r0, 0)
    }

    #[inline(never)]
    fn non_stack_key_lookup(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        global_key: &mut u32,
    ) -> u64 {
        let map_array = &raw const MAP_ARRAY;
        *global_key = 1;
        let val =
            bpf_map_lookup_elem(map_array, (&raw const *global_key).cast());
        store32(val, 0, 4);
        load32(val, 0)
    }

    breaks!(
        an_array_with_a_constant_no_nullness_out_of_bounds,
        an_array_with_a_constant_too_small,
        an_array_with_a_constant_too_big,
        mixed_const_and_non_const_key_lookup,
        key_lookup_at_invalid_fp,
        non_stack_key_lookup,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_array_access.c:716`, `doesnt_reject_irrelevant_maps`
/// ("doesn't reject UINT64_MAX as s64 for irrelevant maps"): the 8-byte key
/// `0xFFFFFFFFFFFFFFFF` of `map_hash_48b`, then `index` past the null check
/// or 42. `__success __retval(42)`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn doesnt_reject_irrelevant_maps(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0xFFFFFFFFFFFFFFFF;
        if let Some(value) = value {
            return load32(value.as_ptr(), 0);
        }
        42
    }

    holds!(doesnt_reject_irrelevant_maps => [LinuxSafe, XDP]);
};

/// `progs/verifier_value.c:22`, `store_of_cleared_call_register` ("map
/// element value store of cleared call register"): `*(u64 *)(r0 + 0) = r1`
/// stores `r1`, which the call of `bpf_map_lookup_elem` leaves unwritten.
/// `__failure __msg("R1 !read_ok") __failure_unpriv __msg_unpriv("R1
/// !read_ok")`: the kernel ends the load for both loaders.
///
/// The unprivileged loader reads as
/// `store_of_cleared_call_register_unprivileged`: the kernel ends the load for
/// it.
const _: () = {
    #[inline(never)]
    fn store_of_cleared_call_register(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(_value) = value else {
            return 0;
        };
        ended()
    }

    #[inline(never)]
    fn store_of_cleared_call_register_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(_value) = value else {
            return 0;
        };
        ended()
    }

    breaks!(
        store_of_cleared_call_register,
        store_of_cleared_call_register_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value.c:44` to `:127`, "map element value with unaligned
/// store", "... with unaligned load" and "map element value is preserved
/// across register spilling": 8-byte stores and loads at the unaligned
/// offsets 1 to 15 of the 48-byte value (`r0 + 3`, `r8 = r0 + 5`, `r7 = r8
/// + 3`, each `+ 0`, `+ 2`, `+ 4`, `- 2`, `- 4`, `- 7`), the loads past
/// `index < 11`; and the value pointer moved to `foo` spilled at `r10 -
/// 184`, filled into `r3` and stored through. Each program returns the
/// value pointer. `__success __failure_unpriv __msg_unpriv("R0 leaks addr")
/// __retval(0) __flag(BPF_F_ANY_ALIGNMENT)`: the kernel ends each load for
/// the unprivileged loader.
///
/// The unprivileged loader reads as
/// `element_value_with_unaligned_store_unprivileged`,
/// `element_value_with_unaligned_load_unprivileged` and
/// `is_preserved_across_register_spilling_unprivileged`: the kernel ends the
/// loads for it.
const _: () = {
    #[inline(never)]
    fn element_value_with_unaligned_store(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        r0 = r0.wrapping_add(3);
        store64(r0, 0, 42);
        store64(r0, 2, 43);
        store64(r0, -2, 44);
        let mut r8 = r0;
        store64(r8, 0, 32);
        store64(r8, 2, 33);
        store64(r8, -2, 34);
        r8 = r8.wrapping_add(5);
        store64(r8, 0, 22);
        store64(r8, 4, 23);
        store64(r8, -7, 24);
        let mut r7 = r8;
        r7 = r7.wrapping_add(3);
        store64(r7, 0, 22);
        store64(r7, 4, 23);
        store64(r7, -4, 24);
        address(r0)
    }

    #[inline(never)]
    fn element_value_with_unaligned_store_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        r0 = r0.wrapping_add(3);
        store64(r0, 0, 42);
        store64(r0, 2, 43);
        store64(r0, -2, 44);
        let mut r8 = r0;
        store64(r8, 0, 32);
        store64(r8, 2, 33);
        store64(r8, -2, 34);
        r8 = r8.wrapping_add(5);
        store64(r8, 0, 22);
        store64(r8, 4, 23);
        store64(r8, -7, 24);
        let mut r7 = r8;
        r7 = r7.wrapping_add(3);
        store64(r7, 0, 22);
        store64(r7, 4, 23);
        store64(r7, -4, 24);
        address(r0)
    }

    #[inline(never)]
    fn element_value_with_unaligned_load(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let r1 = load32(r0, 0);
        if r1 >= 11 {
            return address(r0);
        }
        r0 = r0.wrapping_add(3);
        let _r7 = load64(r0, 0);
        let _r7 = load64(r0, 2);
        let r8 = r0;
        let _r7 = load64(r8, 0);
        let _r7 = load64(r8, 2);
        r0 = r0.wrapping_add(5);
        let _r7 = load64(r0, 0);
        let _r7 = load64(r0, 4);
        address(r0)
    }

    #[inline(never)]
    fn element_value_with_unaligned_load_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let r1 = load32(r0, 0);
        if r1 >= 11 {
            return address(r0);
        }
        r0 = r0.wrapping_add(3);
        let _r7 = load64(r0, 0);
        let _r7 = load64(r0, 2);
        let r8 = r0;
        let _r7 = load64(r8, 0);
        let _r7 = load64(r8, 2);
        r0 = r0.wrapping_add(5);
        let _r7 = load64(r0, 0);
        let _r7 = load64(r0, 4);
        address(r0)
    }

    #[inline(never)]
    fn is_preserved_across_register_spilling(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        r0 = r0.wrapping_add(4);
        let r1: u64 = 42;
        store64(r0, 0, r1);
        let slot = r0;
        let r3 = slot;
        let r1: u64 = 42;
        store64(r3, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn is_preserved_across_register_spilling_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        r0 = r0.wrapping_add(4);
        let r1: u64 = 42;
        store64(r0, 0, r1);
        let slot = r0;
        let r3 = slot;
        let r1: u64 = 42;
        store64(r3, 0, r1);
        address(r0)
    }

    pending!(
        element_value_with_unaligned_store,
        element_value_with_unaligned_load,
        is_preserved_across_register_spilling,
        => [LinuxSafe, XDP]
    );
    breaks!(
        element_value_with_unaligned_store_unprivileged,
        element_value_with_unaligned_load_unprivileged,
        is_preserved_across_register_spilling_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_or_null.c:29` to `:101`, "multiple registers share
/// map_lookup_elem result" and "alu ops on ptr_to_map_value_or_null, 1" to
/// "3": the copy `r4` of the maybe-null answer takes the 8-byte store past
/// the null check of `r0`, after `r4 += -2; r4 += 2`, `r4 &= -1` or `r4 <<=
/// 1` in the three other programs. `SEC("tc") __success __retval(0)` and
/// `__failure __msg("R4 pointer arithmetic on map_value_or_null")`: the
/// kernel loads the first program and ends the load of the other three.
const _: () = {
    #[inline(never)]
    fn share_map_lookup_elem_result(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 10;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let r4 = r0;
        if !r0.is_null() {
            store64(r4, 0, 0);
        }
        address(r0)
    }

    #[inline(never)]
    fn map_value_or_null_1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 10;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let mut r4 = r0;
        r4 = r4.wrapping_offset(-2);
        r4 = r4.wrapping_add(2);
        if !r0.is_null() {
            store64(r4, 0, 0);
        }
        address(r0)
    }

    #[inline(never)]
    fn map_value_or_null_2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 10;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let r4: *mut u8 = core::ptr::with_exposed_provenance_mut(offset(
            address(r0) & i64::from(-1_i32).cast_unsigned(),
        ));
        if !r0.is_null() {
            store64(r4, 0, 0);
        }
        address(r0)
    }

    #[inline(never)]
    fn map_value_or_null_3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 10;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let r4: *mut u8 =
            core::ptr::with_exposed_provenance_mut(offset(address(r0) << 1));
        if !r0.is_null() {
            store64(r4, 0, 0);
        }
        address(r0)
    }

    pending!(share_map_lookup_elem_result => [LinuxSafe, XDP]);
    breaks!(
        map_value_or_null_1,
        map_value_or_null_2,
        map_value_or_null_3,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_or_null.c:125` and `:153`,
/// `multiple_map_lookup_elem_calls` ("invalid memory access with multiple
/// map_lookup_elem calls") and `with_2nd_lookup_in_branch` ("valid indirect
/// map_lookup_elem access with 2nd lookup in branch"): the copy `r4` of the
/// first answer stands across a second call, which leaves `r4` unwritten;
/// where the second call stands on the dead side of `if r2 != 0` with `r2 =
/// 10`, `r4` copies the first answer past the call and takes the store past
/// the null check. `SEC("tc") __failure __msg("R4 !read_ok")` and
/// `__success __retval(0)`: the kernel ends the load of the first program
/// and loads the second.
const _: () = {
    #[inline(never)]
    fn multiple_map_lookup_elem_calls(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value_1: Option<&mut [u8; 8]>,
        value_2: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 10;
        let r0 =
            value_1.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let _r4 = r0;
        let r0 =
            value_2.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        if !r0.is_null() {
            return ended();
        }
        address(r0)
    }

    #[inline(never)]
    fn with_2nd_lookup_in_branch(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value_1: Option<&mut [u8; 8]>,
        value_2: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 10;
        let mut r0 =
            value_1.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let r2: u64 = 10;
        if r2 == 0 {
            r0 = value_2
                .map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        }
        let r4 = r0;
        if !r0.is_null() {
            store64(r4, 0, 0);
        }
        address(r0)
    }

    breaks!(multiple_map_lookup_elem_calls => [LinuxSafe, XDP]);
    pending!(with_2nd_lookup_in_branch => [LinuxSafe, XDP]);
};

/// `progs/verifier_value_or_null.c:183`, `map_access_from_else_condition`
/// ("invalid map access from else condition"): `index` at least 10 skips
/// `r1 += 1` and reaches `r1 <<= 2; r0 += r1` unbounded. `__failure
/// __msg("R0 unbounded memory access") __failure_unpriv __msg_unpriv("R0
/// leaks addr") __flag(BPF_F_ANY_ALIGNMENT)`: the kernel ends the load.
///
/// The unprivileged loader reads as
/// `map_access_from_else_condition_unprivileged`: the kernel ends the load for
/// it.
const _: () = {
    #[inline(never)]
    fn map_access_from_else_condition(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1 = load32(r0, 0);
        if r1 < 11 - 1 {
            r1 = r1.wrapping_add(1);
        }
        r1 <<= 2;
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn map_access_from_else_condition_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1 = load32(r0, 0);
        if r1 < 11 - 1 {
            r1 = r1.wrapping_add(1);
        }
        r1 <<= 2;
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        address(r0)
    }

    breaks!(
        map_access_from_else_condition,
        map_access_from_else_condition_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_or_null.c:214`, `lookup_and_null_branch_prediction`
/// ("map lookup and null branch prediction"): `if r6 == 0` and `if r6 != 0`
/// on the answer cover both sides, so the write `r10 += 10` stands on a
/// dead path. `SEC("tc") __success __retval(0)`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn lookup_and_null_branch_prediction(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 10;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let r6 = r0;
        if r6.is_null() {
            return address(r0);
        }
        if !r6.is_null() {
            return address(r0);
        }
        ended()
    }

    pending!(lookup_and_null_branch_prediction => [LinuxSafe, XDP]);
};

/// `progs/verifier_value_or_null.c:237`, `null_check_ids_in_regsafe`
/// ("MAP_VALUE_OR_NULL check_ids() in regsafe()"): `r9` and `r8` hold two
/// answers, `r9 = r8` runs where one time stamp stays at most the other,
/// and the 8-byte load through `r8` follows the null check of `r9` alone.
/// `SEC("cgroup/skb") __failure __msg("R8 invalid mem access
/// 'map_value_or_null'") __failure_unpriv __flag(BPF_F_TEST_STATE_FREQ)`:
/// the kernel ends the load.
///
/// The unprivileged loader reads as `null_check_ids_in_regsafe_unprivileged`:
/// the kernel ends the load for it.
const _: () = {
    #[inline(never)]
    fn null_check_ids_in_regsafe(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value_1: Option<&mut [u8; 8]>,
        value_2: Option<&mut [u8; 8]>,
        time_1: u64,
        time_2: u64,
    ) -> u64 {
        let _key: u64 = 0;
        let mut r9 =
            value_1.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let r8 =
            value_2.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let r7 = time_1;
        let r6 = time_2;
        if r6 <= r7 {
            r9 = r8;
        }
        if !r9.is_null() {
            let _r0 = load64(r8, 0);
        }
        0
    }

    #[inline(never)]
    fn null_check_ids_in_regsafe_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB>,
        value_1: Option<&mut [u8; 8]>,
        value_2: Option<&mut [u8; 8]>,
        time_1: u64,
        time_2: u64,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let mut r9 =
            value_1.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let r8 =
            value_2.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let r7 = time_1;
        let r6 = time_2;
        if r6 <= r7 {
            r9 = r8;
        }
        if !r9.is_null() {
            let _r0 = load64(r8, 0);
        }
        0
    }

    breaks!(
        null_check_ids_in_regsafe,
        null_check_ids_in_regsafe_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_ptr_arith.c:42` to `:379`, the scalar a program
/// adds to a value of one of two maps (`map_hash_16b`, 16 bytes, where
/// `skb->len` differs from 1, and `map_array_48b`, 48 bytes, where it
/// equals 1): the first value byte picks the offset 3, `-6 & 7` (2), 5,
/// `random & 3` or `random & 7` on each side ("map access: known scalar +=
/// value_ptr unknown vs const", "const vs unknown", "const vs const (ne)",
/// "const vs const (eq)", "unknown vs unknown (eq)", "unknown vs unknown
/// (lt)", "unknown vs unknown (gt)"), or the offset is 4 for both maps
/// ("from different maps", "value_ptr -= known scalar from different maps",
/// "from different maps, but same value properties", the last over
/// `map_hash_48b` and `map_array_48b`), before a 1-byte load; each program
/// returns 1. `__success __retval(1)` with `__success_unpriv` for the
/// offsets equal on both sides and `__failure_unpriv __msg_unpriv("R1
/// tried to add from different maps, paths or scalars")` (or `__msg_unpriv(
/// "R0 min value is negative")`) for the others: the kernel loads four
/// programs for both loaders and ends the load of the other six for the
/// unprivileged loader.
/// Each row names the body of the privileged loader and the body of the
/// unprivileged loader.
///
/// The unprivileged loader reads as the ten `_unprivileged` bodies: the
/// kernel loads `ptr_const_vs_const_eq`, `ptr_unknown_vs_unknown_eq`,
/// `value_ptr_from_different_maps` and `maps_but_same_value_properties` and
/// ends the other six loads for it.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro maps($(
        $name:ident / $unprivileged:ident
            ($random:ident, $left:literal, $right:literal)
            |$r0:ident| $body:block
    )+) {
        $(
            #[inline(never)]
            fn $name(
                _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
                len: u32,
                $random: u64,
                left: Option<&[u8; $left]>,
                right: Option<&[u8; $right]>,
            ) -> u64 {
                let _ = $random;
                let r0 = u64::from(len);
                let _key: u64 = 0;
                let answer = if r0 == 1 {
                    right.map_or(core::ptr::null(), |value| value.as_ptr())
                } else {
                    left.map_or(core::ptr::null(), |value| value.as_ptr())
                };
                if !answer.is_null() {
                    let $r0 = answer;
                    $body
                }
                1
            }

            #[inline(never)]
            fn $unprivileged(
                _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
                len: u32,
                $random: u64,
                left: Option<&[u8; $left]>,
                right: Option<&[u8; $right]>,
            ) -> u64 {
                unprivileged();
                let _ = $random;
                let r0 = u64::from(len);
                let _key: u64 = 0;
                let answer = if r0 == 1 {
                    right.map_or(core::ptr::null(), |value| value.as_ptr())
                } else {
                    left.map_or(core::ptr::null(), |value| value.as_ptr())
                };
                if !answer.is_null() {
                    let $r0 = answer;
                    $body
                }
                1
            }
        )+
    }

    maps! {
        value_ptr_unknown_vs_const / value_ptr_unknown_vs_const_unprivileged
            (random, 16, 48) |r0| {
            let r4 = load8(r0, 0);
            let r1 = if r4 == 1 { 3 } else { 6_u64.wrapping_neg() & 0x7 };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        value_ptr_const_vs_unknown / value_ptr_const_vs_unknown_unprivileged
            (random, 16, 48) |r0| {
            let r4 = load8(r0, 0);
            let r1 = if r4 == 1 { 6_u64.wrapping_neg() & 0x7 } else { 3 };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        ptr_const_vs_const_ne / ptr_const_vs_const_ne_unprivileged
            (random, 16, 48) |r0| {
            let r4 = load8(r0, 0);
            let r1: u64 = if r4 == 1 { 5 } else { 3 };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        ptr_const_vs_const_eq / ptr_const_vs_const_eq_unprivileged
            (random, 16, 48) |r0| {
            let r4 = load8(r0, 0);
            let r1: u64 = if r4 == 1 { 5 } else { 5 };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        ptr_unknown_vs_unknown_eq / ptr_unknown_vs_unknown_eq_unprivileged
            (random, 16, 48) |r0| {
            let r4 = load8(r0, 0);
            let r1 = if r4 == 1 {
                6_u64.wrapping_neg() & 0x7
            } else {
                6_u64.wrapping_neg() & 0x7
            };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        ptr_unknown_vs_unknown_lt / ptr_unknown_vs_unknown_lt_unprivileged
            (random, 16, 48) |r0| {
            let r9 = random;
            let r4 = load8(r0, 0);
            let r1 = if r4 == 1 { r9 & 0x7 } else { r9 & 0x3 };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        ptr_unknown_vs_unknown_gt / ptr_unknown_vs_unknown_gt_unprivileged
            (random, 16, 48) |r0| {
            let r9 = random;
            let r4 = load8(r0, 0);
            let r1 = if r4 == 1 { r9 & 0x3 } else { r9 & 0x7 };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        value_ptr_from_different_maps / value_ptr_from_different_maps_unprivileged
            (random, 16, 48) |r0| {
            let r1 = r0.wrapping_add(4);
            let _r0 = load8(r1, 0);
        }
        known_scalar_from_different_maps / known_scalar_from_different_maps_unprivileged
            (random, 16, 48) |r0| {
            let mut r0 = r0;
            r0 = r0.wrapping_sub(4);
            r0 = r0.wrapping_add(4);
            let _r0 = load8(r0, 0);
        }
        maps_but_same_value_properties / maps_but_same_value_properties_unprivileged
            (random, 48, 48) |r0| {
            let r1 = r0.wrapping_add(4);
            let _r0 = load8(r1, 0);
        }
    }

    pending!(
        ptr_const_vs_const_eq,
        ptr_const_vs_const_eq_unprivileged,
        ptr_unknown_vs_unknown_eq,
        ptr_unknown_vs_unknown_eq_unprivileged,
        value_ptr_from_different_maps,
        value_ptr_from_different_maps_unprivileged,
        maps_but_same_value_properties,
        maps_but_same_value_properties_unprivileged,
        value_ptr_unknown_vs_const,
        value_ptr_const_vs_unknown,
        ptr_const_vs_const_ne,
        ptr_unknown_vs_unknown_lt,
        ptr_unknown_vs_unknown_gt,
        known_scalar_from_different_maps,
        => [LinuxSafe, XDP]
    );
    breaks!(
        value_ptr_unknown_vs_const_unprivileged,
        value_ptr_const_vs_unknown_unprivileged,
        ptr_const_vs_const_ne_unprivileged,
        ptr_unknown_vs_unknown_lt_unprivileged,
        ptr_unknown_vs_unknown_gt_unprivileged,
        known_scalar_from_different_maps_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_ptr_arith.c:409` and `:463`,
/// `value_pointer_and_scalar_1` and `value_pointer_and_scalar_2` ("map
/// access: mixing value pointer and scalar, 1" and "2"): one branch on the
/// first value byte makes `r2` the value pointer plus 0 and the other the
/// scalar 0 plus `0x100000`, and the second branch on the same byte reaches
/// the 1-byte load through `r0` from the side whose `r2` the kernel walks
/// as the pointer (the first program) or as the scalar (the second, whose
/// `r0 = 0x13371337` the load then reads through on the path the kernel
/// walks as dead). `__success __failure_unpriv __msg_unpriv("R2 tried to
/// add from different maps, paths or scalars, pointer arithmetic with it
/// prohibited for !root") __retval(0)`: the kernel ends both loads for the
/// unprivileged loader.
///
/// The unprivileged loader reads as `value_pointer_and_scalar_1_unprivileged`
/// and `value_pointer_and_scalar_2_unprivileged`: the kernel ends both loads
/// for it.
const _: () = {
    #[inline(never)]
    fn value_pointer_and_scalar_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _r0: u64 = 1;
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let r1 = load8(r0, 0);
        let (r2, r3) = if r1 == 0 {
            (address(r0), 0_u64)
        } else {
            (0_u64, 0x100000_u64)
        };
        let r2 = r2.wrapping_add(r3);
        if r1 != 0 && r2 == 0x100000 {
            return 0;
        }
        let _r0 = load8(r0, 0);
        0
    }

    #[inline(never)]
    fn value_pointer_and_scalar_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _r0: u64 = 1;
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let r1 = load8(r0, 0);
        let (r2, r3) = if r1 == 0 {
            (address(r0), 0_u64)
        } else {
            (0_u64, 0x100000_u64)
        };
        let r2 = r2.wrapping_add(r3);
        if r1 != 0 && r2 == 0x100000 {
            return 0;
        }
        let _r0 = load8(r0, 0);
        0
    }

    #[inline(never)]
    fn value_pointer_and_scalar_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _r0: u64 = 1;
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let r1 = load8(r0, 0);
        let (r2, r3) = if r1 == 0 {
            (address(r0), 0_u64)
        } else {
            (0_u64, 0x100000_u64)
        };
        let r2 = r2.wrapping_add(r3);
        let mut r0 = r0;
        if r1 != 0 {
            r0 = core::ptr::with_exposed_provenance(0x13371337);
            if r2 == 0x100000 {
                return 0;
            }
        }
        let _r0 = load8(r0, 0);
        0
    }

    #[inline(never)]
    fn value_pointer_and_scalar_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _r0: u64 = 1;
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let r1 = load8(r0, 0);
        let (r2, r3) = if r1 == 0 {
            (address(r0), 0_u64)
        } else {
            (0_u64, 0x100000_u64)
        };
        let r2 = r2.wrapping_add(r3);
        let mut r0 = r0;
        if r1 != 0 {
            r0 = core::ptr::with_exposed_provenance(0x13371337);
            if r2 == 0x100000 {
                return 0;
            }
        }
        let _r0 = load8(r0, 0);
        0
    }

    pending!(value_pointer_and_scalar_1 => [LinuxSafe, XDP]);
    pending!(value_pointer_and_scalar_2 => [LinuxSafe, XDP]);
    breaks!(
        value_pointer_and_scalar_1_unprivileged,
        value_pointer_and_scalar_2_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_ptr_arith.c:518` to `:582`, "sanitation: alu with
/// different scalars 1" to "3": `r2 + r3` over `0 + 0x100000` or `42 +
/// 0x100001` by the first value word; the sum of two `bpf_map_delete_elem`
/// answers on the array map (each `-EINVAL`, deletion being outside what
/// an array map takes) plus `2 * EINVAL`; and the sum of two `EINVAL * -1`
/// plus `2 * EINVAL`. `__success __success_unpriv` with `__retval(0x100000)`,
/// `__retval(0)` and `__retval(0)`: the kernel loads each program for both
/// loaders.
///
/// The unprivileged loader reads as
/// `alu_with_different_scalars_1_unprivileged`,
/// `alu_with_different_scalars_2_unprivileged` and
/// `alu_with_different_scalars_3_unprivileged`: the kernel loads the programs
/// for it.
const _: () = {
    static MAP_ARRAY_48B: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 48, 1, 0);

    #[inline(never)]
    fn alu_with_different_scalars_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let r0: u64 = 1;
        let _key: u64 = 0;
        let Some(value) = value else {
            return r0;
        };
        let r0 = value.as_ptr();
        let r1 = load32(r0, 0);
        let (r2, r3): (u64, u64) = if r1 == 0 {
            (42, 0x100001)
        } else {
            (0, 0x100000)
        };
        r2.wrapping_add(r3)
    }

    #[inline(never)]
    fn alu_with_different_scalars_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let r0: u64 = 1;
        let _key: u64 = 0;
        let Some(value) = value else {
            return r0;
        };
        let r0 = value.as_ptr();
        let r1 = load32(r0, 0);
        let (r2, r3): (u64, u64) = if r1 == 0 {
            (42, 0x100001)
        } else {
            (0, 0x100000)
        };
        r2.wrapping_add(r3)
    }

    #[inline(never)]
    fn alu_with_different_scalars_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r0: u64 = 1;
        let r1 = map_array_48b;
        let r6 = r1;
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r2 = r10.wrapping_offset(-16);
        let r7: u64 = 0;
        store64(r10, -16, r7);
        let r7 = bpf_map_delete_elem(r1.cast(), r2);
        let r1 = r6;
        let r2 = r10.wrapping_offset(-16);
        let r6 = bpf_map_delete_elem(r1.cast(), r2);
        let mut r8 = r6;
        r8 = r8.wrapping_add(r7);
        let mut r0 = r8;
        r0 = r0.wrapping_add(22);
        r0 = r0.wrapping_add(22);
        r0
    }

    #[inline(never)]
    fn alu_with_different_scalars_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_array_48b = &raw const MAP_ARRAY_48B;
        let _r0: u64 = 1;
        let r1 = map_array_48b;
        let r6 = r1;
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r2 = r10.wrapping_offset(-16);
        let r7: u64 = 0;
        store64(r10, -16, r7);
        let r7 = bpf_map_delete_elem(r1.cast(), r2);
        let r1 = r6;
        let r2 = r10.wrapping_offset(-16);
        let r6 = bpf_map_delete_elem(r1.cast(), r2);
        let mut r8 = r6;
        r8 = r8.wrapping_add(r7);
        let mut r0 = r8;
        r0 = r0.wrapping_add(22);
        r0 = r0.wrapping_add(22);
        r0
    }

    #[inline(never)]
    fn alu_with_different_scalars_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut r0: u64 = 22;
        r0 = r0.wrapping_mul(i64::from(-1_i32).cast_unsigned());
        let r7 = r0;
        let mut r0: u64 = 22;
        r0 = r0.wrapping_mul(i64::from(-1_i32).cast_unsigned());
        let r6 = r0;
        let mut r8 = r6;
        r8 = r8.wrapping_add(r7);
        let mut r0 = r8;
        r0 = r0.wrapping_add(22);
        r0 = r0.wrapping_add(22);
        r0
    }

    #[inline(never)]
    fn alu_with_different_scalars_3_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut r0: u64 = 22;
        r0 = r0.wrapping_mul(i64::from(-1_i32).cast_unsigned());
        let r7 = r0;
        let mut r0: u64 = 22;
        r0 = r0.wrapping_mul(i64::from(-1_i32).cast_unsigned());
        let r6 = r0;
        let mut r8 = r6;
        r8 = r8.wrapping_add(r7);
        let mut r0 = r8;
        r0 = r0.wrapping_add(22);
        r0 = r0.wrapping_add(22);
        r0
    }

    holds!(
        alu_with_different_scalars_1,
        alu_with_different_scalars_1_unprivileged,
        alu_with_different_scalars_2,
        alu_with_different_scalars_2_unprivileged,
        alu_with_different_scalars_3,
        alu_with_different_scalars_3_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_ptr_arith.c:605` to `:1309`, the constants and
/// masked scalars a program adds to or subtracts from the value pointer of
/// the 48-byte array before a 1-byte load, the program returning 1 past
/// the load or past a null answer: `r0 += 48; r0 -= 48`, `+= 49; -= 49`,
/// `+= 47; -= 47` ("value_ptr += known scalar, upper oob arith, test 1" to
/// "test 3"); `+= 47; -= 48`, `+= 47; -= 48; += 1`, `+= 47; -= 47`
/// ("value_ptr -= known scalar, lower oob arith, test 1" to "test 3"); `r1
/// = 4; r1 += r0` ("known scalar += value_ptr"); `r0 += 4`, `+= 49`, `+=
/// -1`, `+= 5; += -2; += -1` ("value_ptr += known scalar, 1" to "4"); `r1 =
/// (byte & 0xf) + r0` ("unknown scalar += value_ptr, 1"); `r0 += byte &
/// 0xf` ("value_ptr += unknown scalar, 1"); `r0 += r0` ("value_ptr +=
/// value_ptr"); `r1 = 4 - r0` ("known scalar -= value_ptr"); `r0 -= 4`
/// ("value_ptr -= known scalar"); `r0 += 6; r0 -= 4` ("value_ptr -= known
/// scalar, 2"); `r1 = (byte & 0xf) - r0` ("unknown scalar -= value_ptr");
/// `r0 -= byte & 0xf` ("value_ptr -= unknown scalar"); and `r0 += (byte &
/// 0xf) | 0x7; r0 -= byte & 0x7` ("value_ptr -= unknown scalar, 2").
/// `__success __success_unpriv __retval(1)` for the offsets that stay in
/// the value on every step; `__success __failure_unpriv __msg_unpriv("R0
/// pointer arithmetic of map value goes out of range")` for the steps
/// through 48 or 49 and back; `__failure` with `__msg("R0 min value is
/// negative")`, `__msg("invalid access to map value")`, `__msg("R0 pointer
/// += pointer prohibited")` and `__msg("R1 tried to subtract pointer from
/// scalar")` for the others: the kernel loads the programs whose every
/// step stays in the value and ends the load of the rest for at least one
/// loader.
/// A row with a second name names the body of the unprivileged loader beside
/// the body of the privileged loader.
///
/// The unprivileged loader reads as the nineteen `_unprivileged` bodies: the
/// kernel loads the programs whose every step stays in the value and ends
/// the rest for it.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro arith($(
        $name:ident $(/ $unprivileged:ident)? |$r0:ident| $body:block
    )+) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>, value: Option<&[u8; 48]>) -> u64 {
                let _key: u64 = 0;
                if let Some(value) = value {
                    let $r0 = value.as_ptr();
                    $body
                }
                1
            }

            $(
                #[inline(never)]
                fn $unprivileged(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>, value: Option<&[u8; 48]>) -> u64 {
                    unprivileged();
                    let _key: u64 = 0;
                    if let Some(value) = value {
                        let $r0 = value.as_ptr();
                        $body
                    }
                    1
                }
            )?
        )+
    }

    arith! {
        upper_oob_arith_test_1 / upper_oob_arith_test_1_unprivileged |r0| {
            let r1: u64 = 48;
            let r0 = r0.wrapping_add(offset(r1)).wrapping_sub(offset(r1));
            let _r0 = load8(r0, 0);
        }
        upper_oob_arith_test_2 / upper_oob_arith_test_2_unprivileged |r0| {
            let r1: u64 = 49;
            let r0 = r0.wrapping_add(offset(r1)).wrapping_sub(offset(r1));
            let _r0 = load8(r0, 0);
        }
        upper_oob_arith_test_3 / upper_oob_arith_test_3_unprivileged |r0| {
            let r1: u64 = 47;
            let r0 = r0.wrapping_add(offset(r1)).wrapping_sub(offset(r1));
            let _r0 = load8(r0, 0);
        }
        lower_oob_arith_test_1 |r0| {
            let r0 = r0.wrapping_add(47).wrapping_sub(48);
            let _r0 = load8(r0, 0);
        }
        lower_oob_arith_test_2 / lower_oob_arith_test_2_unprivileged |r0| {
            let r0 = r0.wrapping_add(47).wrapping_sub(48).wrapping_add(1);
            let _r0 = load8(r0, 0);
        }
        lower_oob_arith_test_3 / lower_oob_arith_test_3_unprivileged |r0| {
            let r0 = r0.wrapping_add(47).wrapping_sub(47);
            let _r0 = load8(r0, 0);
        }
        access_known_scalar_value_ptr_1
            / access_known_scalar_value_ptr_1_unprivileged |r0| {
            let r1: u64 = 4;
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        value_ptr_known_scalar_1
            / value_ptr_known_scalar_1_unprivileged |r0| {
            let r0 = r0.wrapping_add(4);
            let _r1 = load8(r0, 0);
        }
        value_ptr_known_scalar_2_1
            / value_ptr_known_scalar_2_1_unprivileged |r0| {
            let r0 = r0.wrapping_add(49);
            let _r1 = load8(r0, 0);
        }
        value_ptr_known_scalar_3
            / value_ptr_known_scalar_3_unprivileged |r0| {
            let r0 = r0.wrapping_offset(-1);
            let _r1 = load8(r0, 0);
        }
        value_ptr_known_scalar_4
            / value_ptr_known_scalar_4_unprivileged |r0| {
            let r0 = r0.wrapping_add(5).wrapping_offset(-2).wrapping_offset(-1);
            let _r1 = load8(r0, 0);
        }
        unknown_scalar_value_ptr_1
            / unknown_scalar_value_ptr_1_unprivileged |r0| {
            let mut r1 = load8(r0, 0);
            r1 &= 0xf;
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        value_ptr_unknown_scalar_1
            / value_ptr_unknown_scalar_1_unprivileged |r0| {
            let mut r1 = load8(r0, 0);
            r1 &= 0xf;
            let r0 = r0.wrapping_add(offset(r1));
            let _r1 = load8(r0, 0);
        }
        access_value_ptr_value_ptr_1
            / access_value_ptr_value_ptr_1_unprivileged |r0| {
            let r0 = r0.wrapping_add(offset(address(r0)));
            let _r1 = load8(r0, 0);
        }
        access_known_scalar_value_ptr_2
            / access_known_scalar_value_ptr_2_unprivileged |r0| {
            let r1 = 4_u64.wrapping_sub(address(r0));
            let _r0 = load8(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        access_value_ptr_known_scalar
            / access_value_ptr_known_scalar_unprivileged |r0| {
            let r0 = r0.wrapping_sub(4);
            let _r1 = load8(r0, 0);
        }
        value_ptr_known_scalar_2_2
            / value_ptr_known_scalar_2_2_unprivileged |r0| {
            let r1: u64 = 6;
            let r2: u64 = 4;
            let r0 = r0.wrapping_add(offset(r1)).wrapping_sub(offset(r2));
            let _r1 = load8(r0, 0);
        }
        access_unknown_scalar_value_ptr
            / access_unknown_scalar_value_ptr_unprivileged |r0| {
            let mut r1 = load8(r0, 0);
            r1 &= 0xf;
            let r1 = r1.wrapping_sub(address(r0));
            let _r0 = load8(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        access_value_ptr_unknown_scalar
            / access_value_ptr_unknown_scalar_unprivileged |r0| {
            let mut r1 = load8(r0, 0);
            r1 &= 0xf;
            let r0 = r0.wrapping_sub(offset(r1));
            let _r1 = load8(r0, 0);
        }
        value_ptr_unknown_scalar_2_2
            / value_ptr_unknown_scalar_2_2_unprivileged |r0| {
            let mut r1 = load8(r0, 0);
            r1 &= 0xf;
            r1 |= 0x7;
            let r0 = r0.wrapping_add(offset(r1));
            let mut r1 = load8(r0, 0);
            r1 &= 0x7;
            let r0 = r0.wrapping_sub(offset(r1));
            let _r1 = load8(r0, 0);
        }
    }

    holds!(
        upper_oob_arith_test_3,
        upper_oob_arith_test_3_unprivileged,
        lower_oob_arith_test_3,
        lower_oob_arith_test_3_unprivileged,
        access_known_scalar_value_ptr_1,
        access_known_scalar_value_ptr_1_unprivileged,
        value_ptr_known_scalar_1,
        value_ptr_known_scalar_1_unprivileged,
        value_ptr_known_scalar_4,
        value_ptr_known_scalar_4_unprivileged,
        unknown_scalar_value_ptr_1,
        unknown_scalar_value_ptr_1_unprivileged,
        value_ptr_unknown_scalar_1,
        value_ptr_unknown_scalar_1_unprivileged,
        value_ptr_known_scalar_2_2,
        value_ptr_known_scalar_2_2_unprivileged,
        value_ptr_unknown_scalar_2_2,
        value_ptr_unknown_scalar_2_2_unprivileged,
        upper_oob_arith_test_1,
        upper_oob_arith_test_2,
        lower_oob_arith_test_2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        upper_oob_arith_test_1_unprivileged,
        upper_oob_arith_test_2_unprivileged,
        lower_oob_arith_test_1,
        lower_oob_arith_test_2_unprivileged,
        value_ptr_known_scalar_2_1,
        value_ptr_known_scalar_2_1_unprivileged,
        value_ptr_known_scalar_3,
        value_ptr_known_scalar_3_unprivileged,
        access_value_ptr_value_ptr_1,
        access_value_ptr_value_ptr_1_unprivileged,
        access_known_scalar_value_ptr_2,
        access_known_scalar_value_ptr_2_unprivileged,
        access_value_ptr_known_scalar,
        access_value_ptr_known_scalar_unprivileged,
        access_unknown_scalar_value_ptr,
        access_unknown_scalar_value_ptr_unprivileged,
        access_value_ptr_unknown_scalar,
        access_value_ptr_unknown_scalar_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_ptr_arith.c:892` to `:1125`, the loads of 4 bytes
/// at a moved value pointer that return what they read: `r1 = 28; r1 +=
/// r0` and `r0 += 16; r0 += 12` (`foo[6]`, "value_ptr += known scalar, 5"
/// and "6"); `0x12345678` stored at 0 and read back past `r0 += 2; r0 -= 2`
/// ("value_ptr += N, value_ptr -= N known scalar"); `(word & 31) + r0`
/// unmoved, after `r0 += -1; r0 += 1`, and after `r0 += 19`
/// ("unknown scalar += value_ptr, 2" to "4"); `r0 += word & 31` ("value_ptr
/// += unknown scalar, 2"); and the comparison of the second word with `(third
/// & 1) | 1` before `r0 += r3` ("value_ptr += unknown scalar, 3").
/// `__success __success_unpriv` with `__retval(0xabcdef12)`,
/// `__retval(0x12345678)` and `__retval(1)`; `__success __failure_unpriv
/// __msg_unpriv("R0 pointer arithmetic of map value goes out of range")` for
/// the step through `-1`; `__failure __msg("R1 max value is outside of the
/// allowed memory range")` for `19 + 31 + 4` past 48: the kernel loads six
/// programs for both loaders and ends the load of two.
///
/// The unprivileged loader reads as `value_ptr_known_scalar_5_unprivileged`,
/// `value_ptr_known_scalar_6_unprivileged`,
/// `value_ptr_n_known_scalar_unprivileged`,
/// `unknown_scalar_value_ptr_2_unprivileged`,
/// `unknown_scalar_value_ptr_3_unprivileged`,
/// `unknown_scalar_value_ptr_4_unprivileged`,
/// `value_ptr_unknown_scalar_2_1_unprivileged` and
/// `value_ptr_unknown_scalar_3_unprivileged`: the kernel loads
/// `value_ptr_known_scalar_5`, `value_ptr_known_scalar_6`,
/// `value_ptr_n_known_scalar`, `unknown_scalar_value_ptr_2`,
/// `value_ptr_unknown_scalar_2_1` and `value_ptr_unknown_scalar_3` and ends
/// `unknown_scalar_value_ptr_3` and `unknown_scalar_value_ptr_4` for it.
const _: () = {
    #[inline(never)]
    fn value_ptr_known_scalar_5(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let r1: u64 = (6 + 1) * 4;
        let r1 = r0.wrapping_add(offset(r1));
        load32(r1, 0)
    }

    #[inline(never)]
    fn value_ptr_known_scalar_5_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let r1: u64 = (6 + 1) * 4;
        let r1 = r0.wrapping_add(offset(r1));
        load32(r1, 0)
    }

    #[inline(never)]
    fn value_ptr_known_scalar_6(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        r0 = r0.wrapping_add((3 + 1) * 4);
        r0 = r0.wrapping_add(3 * 4);
        load32(r0, 0)
    }

    #[inline(never)]
    fn value_ptr_known_scalar_6_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        r0 = r0.wrapping_add((3 + 1) * 4);
        r0 = r0.wrapping_add(3 * 4);
        load32(r0, 0)
    }

    #[inline(never)]
    fn value_ptr_n_known_scalar(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let r1 = u64::from(0x12345678_u32);
        store32(r0, 0, r1);
        r0 = r0.wrapping_add(2);
        r0 = r0.wrapping_sub(2);
        load32(r0, 0)
    }

    #[inline(never)]
    fn value_ptr_n_known_scalar_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let r1 = u64::from(0x12345678_u32);
        store32(r0, 0, r1);
        r0 = r0.wrapping_add(2);
        r0 = r0.wrapping_sub(2);
        load32(r0, 0)
    }

    #[inline(never)]
    fn unknown_scalar_value_ptr_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let mut r1 = load32(r0, 0);
        r1 &= 31;
        let r1 = r0.wrapping_add(offset(r1));
        load32(r1, 0)
    }

    #[inline(never)]
    fn unknown_scalar_value_ptr_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let mut r1 = load32(r0, 0);
        r1 &= 31;
        let r1 = r0.wrapping_add(offset(r1));
        load32(r1, 0)
    }

    #[inline(never)]
    fn unknown_scalar_value_ptr_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        r0 = r0.wrapping_offset(-1);
        r0 = r0.wrapping_add(1);
        let mut r1 = load32(r0, 0);
        r1 &= 31;
        let r1 = r0.wrapping_add(offset(r1));
        load32(r1, 0)
    }

    #[inline(never)]
    fn unknown_scalar_value_ptr_3_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        r0 = r0.wrapping_offset(-1);
        r0 = r0.wrapping_add(1);
        let mut r1 = load32(r0, 0);
        r1 &= 31;
        let r1 = r0.wrapping_add(offset(r1));
        load32(r1, 0)
    }

    #[inline(never)]
    fn unknown_scalar_value_ptr_4(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        r0 = r0.wrapping_add(19);
        let mut r1 = load32(r0, 0);
        r1 &= 31;
        let r1 = r0.wrapping_add(offset(r1));
        load32(r1, 0)
    }

    #[inline(never)]
    fn unknown_scalar_value_ptr_4_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        r0 = r0.wrapping_add(19);
        let mut r1 = load32(r0, 0);
        r1 &= 31;
        let r1 = r0.wrapping_add(offset(r1));
        load32(r1, 0)
    }

    #[inline(never)]
    fn value_ptr_unknown_scalar_2_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        let mut r1 = load32(r0, 0);
        r1 &= 31;
        r0 = r0.wrapping_add(offset(r1));
        load32(r0, 0)
    }

    #[inline(never)]
    fn value_ptr_unknown_scalar_2_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        let mut r1 = load32(r0, 0);
        r1 &= 31;
        r0 = r0.wrapping_add(offset(r1));
        load32(r0, 0)
    }

    #[inline(never)]
    fn value_ptr_unknown_scalar_3(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 2;
        };
        let mut r0 = value.as_ptr();
        let mut r1 = load64(r0, 0);
        let r2 = load64(r0, 8);
        let mut r3 = load64(r0, 16);
        r1 &= 0xf;
        let _ = r1;
        r3 &= 1;
        r3 |= 1;
        if r2 > r3 {
            return 2;
        }
        r0 = r0.wrapping_add(offset(r3));
        let _r0 = load8(r0, 0);
        1
    }

    #[inline(never)]
    fn value_ptr_unknown_scalar_3_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 2;
        };
        let mut r0 = value.as_ptr();
        let mut r1 = load64(r0, 0);
        let r2 = load64(r0, 8);
        let mut r3 = load64(r0, 16);
        r1 &= 0xf;
        let _ = r1;
        r3 &= 1;
        r3 |= 1;
        if r2 > r3 {
            return 2;
        }
        r0 = r0.wrapping_add(offset(r3));
        let _r0 = load8(r0, 0);
        1
    }

    holds!(
        value_ptr_known_scalar_5,
        value_ptr_known_scalar_5_unprivileged,
        value_ptr_known_scalar_6,
        value_ptr_known_scalar_6_unprivileged,
        value_ptr_n_known_scalar,
        value_ptr_n_known_scalar_unprivileged,
        unknown_scalar_value_ptr_2,
        unknown_scalar_value_ptr_2_unprivileged,
        value_ptr_unknown_scalar_2_1,
        value_ptr_unknown_scalar_2_1_unprivileged,
        value_ptr_unknown_scalar_3,
        value_ptr_unknown_scalar_3_unprivileged,
        unknown_scalar_value_ptr_3,
        => [LinuxSafe, XDP]
    );
    breaks!(
        unknown_scalar_value_ptr_3_unprivileged,
        unknown_scalar_value_ptr_4,
        unknown_scalar_value_ptr_4_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_ptr_arith.c:1344` and `:1368`,
/// `access_value_ptr_value_ptr_2` ("map access: value_ptr -= value_ptr")
/// and `to_leak_tainted_dst_reg` ("map access: trying to leak tainted dst
/// reg"): `r0 -= r0` turns the value pointer into the scalar 0 before a
/// 1-byte load through it; `r2 = r0; w1 = 0xFFFFFFFF; r2 -= r1` moves a
/// copy of the value pointer by `0xffffffff` and stores it into the value.
/// `__failure __msg("R0 invalid mem access 'scalar'") __msg_unpriv("R0
/// pointer -= pointer prohibited")` and `__failure __msg("math between
/// map_value pointer and 4294967295 is not allowed") __failure_unpriv`: the
/// kernel ends both loads.
///
/// The unprivileged loader reads as `access_value_ptr_value_ptr_2_unprivileged`
/// and `to_leak_tainted_dst_reg_unprivileged`: the kernel ends both loads for
/// it.
const _: () = {
    #[inline(never)]
    fn access_value_ptr_value_ptr_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        if let Some(value) = value {
            let r0 = value.as_ptr();
            let _r0 = address(r0).wrapping_sub(address(r0));
            return ended();
        }
        1
    }

    #[inline(never)]
    fn access_value_ptr_value_ptr_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&[u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        if let Some(value) = value {
            let r0 = value.as_ptr();
            let _r0 = address(r0).wrapping_sub(address(r0));
            return ended();
        }
        1
    }

    #[inline(never)]
    fn to_leak_tainted_dst_reg(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _r0: u64 = 0;
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        let mut r2 = r0;
        let r1 = u64::from(0xFFFFFFFF_u32);
        r2 = r2.wrapping_sub(offset(r1));
        store64(r0, 0, address(r2));
        0
    }

    #[inline(never)]
    fn to_leak_tainted_dst_reg_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _r0: u64 = 0;
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        let mut r2 = r0;
        let r1 = u64::from(0xFFFFFFFF_u32);
        r2 = r2.wrapping_sub(offset(r1));
        store64(r0, 0, address(r2));
        0
    }

    breaks!(
        access_value_ptr_value_ptr_2,
        access_value_ptr_value_ptr_2_unprivileged,
        to_leak_tainted_dst_reg,
        to_leak_tainted_dst_reg_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_ptr_arith.c:1397` and `:1418`, "32bit pkt_ptr -=
/// scalar" and "32bit scalar -= pkt_ptr": past the check that 40 bytes of
/// the packet stand, `w6 -= w4` and `w4 -= w7` subtract the low 32 bits of
/// one packet pointer from another, which turns the destination into a
/// scalar. `SEC("tc") __success __retval(0) __flag(BPF_F_ANY_ALIGNMENT)`:
/// the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn _32bit_pkt_ptr_scalar(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r8 = packet.len();
        let r7 = packet.as_ptr();
        let r6 = r7.wrapping_add(40);
        if 40 <= r8 {
            let w4 = low32(address(r7));
            let _w6 = low32(address(r6)).wrapping_sub(w4);
        }
        0
    }

    #[inline(never)]
    fn _32bit_scalar_pkt_ptr(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &[u8],
    ) -> u64 {
        let r8 = packet.len();
        let r7 = packet.as_ptr();
        let r6 = r7.wrapping_add(40);
        if 40 <= r8 {
            let w4 = low32(address(r6));
            let _w4 = w4.wrapping_sub(low32(address(r7)));
        }
        0
    }

    pending!(
        _32bit_pkt_ptr_scalar,
        _32bit_scalar_pkt_ptr,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_illegal_alu.c:23` to `:95`, "map element value
/// illegal alu op, 1" to "4": the value pointer passes `r0 &= 8`, `w0 +=
/// 0`, `r0 /= 42` or `r0 = be64 r0` before an 8-byte store of 22 through
/// it. `__failure` with `__msg("R0 bitwise operator &= on pointer")`,
/// `__msg("R0 32-bit pointer arithmetic prohibited")`, `__msg("R0 pointer
/// arithmetic with /= operator")` and `__msg("invalid mem access
/// 'scalar'")`, each with `__failure_unpriv`: the kernel ends each load.
/// Each row names the body of the privileged loader and the body of the
/// unprivileged loader.
///
/// The unprivileged loader reads as the four `_unprivileged` bodies: the
/// kernel ends the loads for it.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro illegal($(
        $name:ident / $unprivileged:ident |$r0:ident| $op:expr;
    )+) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>, value: Option<&mut [u8; 48]>) -> u64 {
                let _key: u64 = 0;
                let Some(value) = value else {
                    return 0;
                };
                let $r0 = address(value.as_mut_ptr());
                let r0: *mut u8 =
                    core::ptr::with_exposed_provenance_mut(offset($op));
                let r1: u64 = 22;
                store64(r0, 0, r1);
                address(r0)
            }

            #[inline(never)]
            fn $unprivileged(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>, value: Option<&mut [u8; 48]>) -> u64 {
                unprivileged();
                let _key: u64 = 0;
                let Some(value) = value else {
                    return 0;
                };
                let $r0 = address(value.as_mut_ptr());
                let r0: *mut u8 =
                    core::ptr::with_exposed_provenance_mut(offset($op));
                let r1: u64 = 22;
                store64(r0, 0, r1);
                address(r0)
            }
        )+
    }

    illegal! {
        value_illegal_alu_op_1 / value_illegal_alu_op_1_unprivileged |r0|
            r0 & 8;
        value_illegal_alu_op_2 / value_illegal_alu_op_2_unprivileged |r0|
            u64::from(low32(r0).wrapping_add(0));
        value_illegal_alu_op_3 / value_illegal_alu_op_3_unprivileged |r0|
            div64(r0, 42);
        value_illegal_alu_op_4 / value_illegal_alu_op_4_unprivileged |r0|
            r0.swap_bytes();
    }

    breaks!(
        value_illegal_alu_op_1,
        value_illegal_alu_op_1_unprivileged,
        value_illegal_alu_op_2,
        value_illegal_alu_op_2_unprivileged,
        value_illegal_alu_op_3,
        value_illegal_alu_op_3_unprivileged,
        value_illegal_alu_op_4,
        value_illegal_alu_op_4_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_illegal_alu.c:120` and `:150`,
/// `value_illegal_alu_op_5` ("map element value illegal alu op, 5") and
/// `map_ptr_illegal_alu_op` ("map_ptr illegal alu op, map_ptr = -map_ptr"):
/// the value pointer spilled at `r10 - 8` takes `lock *(u64 *)(r2 + 0) +=
/// 4096` and fills back as a scalar, and the map pointer takes `r0 = -r0`;
/// each then stores 22 through `r0`. `__failure __msg("R0 invalid mem
/// access 'scalar'")`, with `__msg_unpriv("leaking pointer from stack off
/// -8")` and `__failure_unpriv __msg_unpriv("R0 pointer arithmetic
/// prohibited")`: the kernel ends both loads.
///
/// The unprivileged loader reads as `value_illegal_alu_op_5_unprivileged` and
/// `map_ptr_illegal_alu_op_unprivileged`: the kernel ends both loads for it.
const _: () = {
    static MAP_HASH_48B: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 48, 1, 0);

    #[inline(never)]
    fn value_illegal_alu_op_5(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        let r3: u64 = 4096;
        let slot = AtomicU64::new(address(r0));
        slot.fetch_add(r3, SeqCst);
        let _r0 = slot.into_inner();
        ended()
    }

    #[inline(never)]
    fn value_illegal_alu_op_5_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        let r3: u64 = 4096;
        let slot = AtomicU64::new(address(r0));
        slot.fetch_add(r3, SeqCst);
        let _r0 = slot.into_inner();
        ended()
    }

    #[inline(never)]
    fn map_ptr_illegal_alu_op(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let map_hash_48b = &raw const MAP_HASH_48B;
        let mut r0 = address(map_hash_48b);
        r0 = r0.wrapping_neg();
        let _ = r0;
        ended()
    }

    #[inline(never)]
    fn map_ptr_illegal_alu_op_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let map_hash_48b = &raw const MAP_HASH_48B;
        let mut r0 = address(map_hash_48b);
        r0 = r0.wrapping_neg();
        let _ = r0;
        ended()
    }

    breaks!(
        value_illegal_alu_op_5,
        value_illegal_alu_op_5_unprivileged,
        map_ptr_illegal_alu_op,
        map_ptr_illegal_alu_op_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_illegal_alu.c:168`,
/// `flow_keys_illegal_variable_offset_alu` ("flow_keys illegal alu op with
/// variable offset"): the `flow_keys` pointer of the context moves by
/// `random & 8` before an 8-byte load through it. `SEC("flow_dissector")
/// __failure __msg("R7 pointer arithmetic on flow_keys prohibited")`: the
/// kernel ends the load.
const _: () = {
    #[inline(never)]
    fn flow_keys_illegal_variable_offset_alu(
        context: &SkBuff<BPF_PROG_TYPE_FLOW_DISSECTOR, BPF_FLOW_DISSECTOR>,
        random: u64,
    ) -> u64 {
        let mut r7 = kernel_pointer::<BpfFlowKeys>(load64(
            ptr::from_ref(context).cast::<u8>(),
            144,
        ))
        .cast::<u8>();
        let mut r8 = random;
        r8 &= 8;
        r7 = r7.wrapping_add(offset(r8));
        load64(r7, 0)
    }

    breaks!(flow_keys_illegal_variable_offset_alu => [LinuxSafe, XDP]);
};

/// `progs/verifier_value_illegal_alu.c:185` to `:197`, the six
/// `DEFINE_BAD_OFFSET_TEST` programs (`bad_offset_divx`, `bad_offset_modk`,
/// `bad_offset_addx`, `bad_offset_divx2`, `bad_offset_modk2`,
/// `bad_offset_addx2`): `BPF_ALU64` division, modulo and addition carrying
/// the offset `-1`, 2 or 1, where a division and a modulo take 0 or 1 and an
/// addition 0. `__failure __msg("BPF_ALU uses reserved fields")`: the
/// kernel ends each load.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro bad_offset($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let _r0: u64 = 1;
                ended()
            }
        )+
    }

    bad_offset!(
        bad_offset_divx,
        bad_offset_modk,
        bad_offset_addx,
        bad_offset_divx2,
        bad_offset_modk2,
        bad_offset_addx2,
    );

    breaks!(
        bad_offset_divx,
        bad_offset_modk,
        bad_offset_addx,
        bad_offset_divx2,
        bad_offset_modk2,
        bad_offset_addx2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_map_ret_val.c:16` to `:83`, "invalid map_fd for function
/// call", "don't check return value before access", "access memory with
/// incorrect alignment" and "sometimes access memory with incorrect
/// alignment": `r1 = map ll` with file descriptor 0 before
/// `bpf_map_delete_elem`; an 8-byte store through the answer of
/// `bpf_map_lookup_elem` on the 8-byte `map_hash_8b` before its null check; an
/// 8-byte store at offset 4 of the value under `BPF_F_STRICT_ALIGNMENT`;
/// and a store through `r0` on the side of the null check where `r0` holds
/// null. `__failure` with `__msg("fd 0 is not pointing to valid bpf_map")`,
/// `__msg("R0 invalid mem access 'map_value_or_null'")`,
/// `__msg("misaligned value access")` and `__msg("R0 invalid mem
/// access")`: the kernel ends each load.
///
/// The unprivileged loader reads as `map_fd_for_function_call_unprivileged`,
/// `check_return_value_before_access_unprivileged`,
/// `access_memory_with_incorrect_alignment_1_unprivileged` and
/// `access_memory_with_incorrect_alignment_2_unprivileged`: the kernel ends the
/// loads for it.
const _: () = {
    #[inline(never)]
    fn map_fd_for_function_call(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2: u64 = 0;
        store64(r10, -8, r2);
        ended()
    }

    #[inline(never)]
    fn map_fd_for_function_call_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
    ) -> u64 {
        unprivileged();
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2: u64 = 0;
        store64(r10, -8, r2);
        ended()
    }

    #[inline(never)]
    fn check_return_value_before_access(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 0;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let r1: u64 = 0;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn check_return_value_before_access_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let r1: u64 = 0;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn access_memory_with_incorrect_alignment_1(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(_value) = value else {
            return 0;
        };
        let _r1: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn access_memory_with_incorrect_alignment_1_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let Some(_value) = value else {
            return 0;
        };
        let _r1: u64 = 0;
        ended()
    }

    #[inline(never)]
    fn access_memory_with_incorrect_alignment_2(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 0;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        if !r0.is_null() {
            let r1: u64 = 0;
            store64(r0, 0, r1);
            return address(r0);
        }
        let r1: u64 = 1;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn access_memory_with_incorrect_alignment_2_unprivileged(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        unprivileged();
        let _key: u64 = 0;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        if !r0.is_null() {
            let r1: u64 = 0;
            store64(r0, 0, r1);
            return address(r0);
        }
        let r1: u64 = 1;
        store64(r0, 0, r1);
        address(r0)
    }

    breaks!(
        map_fd_for_function_call,
        map_fd_for_function_call_unprivileged,
        check_return_value_before_access,
        check_return_value_before_access_unprivileged,
        access_memory_with_incorrect_alignment_1,
        access_memory_with_incorrect_alignment_1_unprivileged,
        access_memory_with_incorrect_alignment_2,
        access_memory_with_incorrect_alignment_2_unprivileged,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_map_lookup_refine.c:26` to `:60`,
/// `mapofmaps_value_as_kfunc_mem_buf`, `mapofmaps_value_as_helper_mem_buf`
/// and `mapofmaps_value_as_helper_fixed_mem`: the answer of
/// `bpf_map_lookup_elem` on the array of maps, an inner map pointer or
/// null, goes unchecked as the 4-byte buffer of `bpf_dynptr_slice`, as the
/// `from` memory of `bpf_csum_diff`, and as the 20-byte `iph` of
/// `bpf_tcp_raw_check_syncookie_ipv4`. `SEC("?tc") __failure
/// __msg("type=map_ptr_or_null expected=fp")`: the kernel ends each load.
const _: () = {
    static OUTER_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0)
            .inner(&OUTER_MAP_INNER);
    static OUTER_MAP_INNER: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    fn mapofmaps_value_as_kfunc_mem_buf(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let outer_map = &raw const OUTER_MAP;
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        let mut dptr = MaybeUninit::<[u8; 16]>::uninit();
        let dptr = dptr.as_mut_ptr().cast::<u8>();
        let key: u32 = 0;
        let inner = bpf_map_lookup_elem(outer_map, (&raw const key).cast());
        bpf_dynptr_from_skb(skb, 0, dptr);
        let p = bpf_dynptr_slice(dptr, 0, inner, 4);
        if !p.is_null() {
            return load8(p, 0);
        }
        0
    }

    #[inline(never)]
    fn mapofmaps_value_as_helper_mem_buf(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        len: u32,
    ) -> u64 {
        let outer_map = &raw const OUTER_MAP;
        let key: u32 = 0;
        let inner = bpf_map_lookup_elem(outer_map, (&raw const key).cast());
        bpf_csum_diff(inner, 4, core::ptr::null(), 0, 0)
            .cast_signed()
            .wrapping_add(i64::from(len))
            .cast_unsigned()
    }

    #[inline(never)]
    fn mapofmaps_value_as_helper_fixed_mem(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
    ) -> u64 {
        let outer_map = &raw const OUTER_MAP;
        let th = [0_u8; 20];
        let key: u32 = 0;
        let inner = bpf_map_lookup_elem(outer_map, (&raw const key).cast());
        bpf_tcp_raw_check_syncookie_ipv4(inner, th.as_ptr())
    }

    breaks!(
        mapofmaps_value_as_kfunc_mem_buf,
        mapofmaps_value_as_helper_mem_buf,
        mapofmaps_value_as_helper_fixed_mem,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_const.c:13` to `:89`, the writes into the global
/// variables `foo` (`const volatile long`, `.rodata`, 42), `bar` (`.bss`)
/// and `bart` (`.data`, 96): `bpf_strtol` of `"84"` into each ("rodata/
/// strtol: write rejected", "bss/strtol: write accepted", "data/strtol:
/// write accepted"), `bpf_check_mtu` with each as `mtu_len` ("rodata/mtu",
/// "bss/mtu", "data/mtu"), a 4-byte volatile store of `skb->mark` into
/// `foo` (`tcx7`) and `bpf_copy_from_user` of `random & 3` bytes into
/// `foo` from a sleepable LSM program (`bprm`, "rodata/mark: write with
/// unknown reg rejected"). Each `tc` program returns `TCX_PASS` (0).
/// `SEC("tc/ingress") __success` for `bar` and `bart`, `__failure
/// __msg("write into map forbidden")` for `foo`: the kernel loads the four
/// writes into `.bss` and `.data` and ends the load of the four into
/// `.rodata`.
const _: () = {
    #[inline(never)]
    fn tcx1(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
        foo: &i64,
    ) -> u64 {
        let buff = [b'8', b'4', b'\0'];
        bpf_strtol(buff.as_ptr(), 3, 0, (&raw const *foo).cast_mut());
        0
    }

    #[inline(never)]
    fn tcx2(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
        bar: &mut i64,
    ) -> u64 {
        let buff = [b'8', b'4', b'\0'];
        bpf_strtol(buff.as_ptr(), 3, 0, bar);
        0
    }

    #[inline(never)]
    fn tcx3(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
        bart: &mut i64,
    ) -> u64 {
        let buff = [b'8', b'4', b'\0'];
        bpf_strtol(buff.as_ptr(), 3, 0, bart);
        0
    }

    #[inline(never)]
    fn tcx4(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
        ifindex: u32,
        foo: &i64,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        bpf_check_mtu(
            skb,
            u64::from(ifindex),
            (&raw const *foo).cast_mut().cast(),
            0,
            0,
        );
        0
    }

    #[inline(never)]
    fn tcx5(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
        ifindex: u32,
        bar: &mut i64,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        bpf_check_mtu(skb, u64::from(ifindex), (&raw mut *bar).cast(), 0, 0);
        0
    }

    #[inline(never)]
    fn tcx6(
        skb: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
        ifindex: u32,
        bart: &mut i64,
    ) -> u64 {
        let skb = core::ptr::from_ref(skb).cast::<u8>();
        bpf_check_mtu(skb, u64::from(ifindex), (&raw mut *bart).cast(), 0, 0);
        0
    }

    #[inline(never)]
    fn tcx7(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS, BPF_TCX_INGRESS>,
        mark: u32,
        foo: &i64,
    ) -> u64 {
        let p = (&raw const *foo).cast_mut().cast::<u32>();
        // SAFETY: `p` names the first 4 bytes of the global `foo`.
        unsafe { p.write_volatile(mark) };
        0
    }

    #[inline(never)]
    fn bprm(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_LSM,
            BPF_LSM_MAC,
            lsm::BprmCommittedCreds,
        >,
        foo: &i64,
        bart: &mut i64,
        random: u32,
    ) -> u64 {
        sleepable();
        let len = random & 3;
        bpf_copy_from_user(
            (&raw const *foo).cast_mut().cast(),
            u64::from(len),
            (&raw mut *bart).cast_const().cast(),
        );
        0
    }

    holds!(tcx2, tcx3, tcx5, tcx6 => [LinuxSafe, XDP]);
    breaks!(tcx1, tcx4, tcx7, bprm => [LinuxSafe, XDP]);
};

/// `verifier/direct_value_access.c:1` to `:224`, "direct map access, write
/// test 1" to "write test 20": `r1 = map_value ll` at an offset of the
/// 48-byte array value (or the 1-byte value of `map_array_small`) and an
/// immediate store through it: 8 bytes at `0 + 0`, `8 + 0`, `8 + 8`, `40
/// + 0`, `32 + 8`, `40 + 4` and `1 - 1`; 1 byte at `47 + 0`; the 2-byte
/// `0xffff` at `46` read back as 1 byte at 47 or 2 bytes at 46; the
/// 2-byte store or load at 47; 2 bytes and 1 byte at 0 of the 1-byte
/// value; and the load offsets `-1`, 48, `1 << 29`, `(1 << 29) - 1` and 1
/// past the value. `.result = ACCEPT` with `.retval = 1`, `0xff` and
/// `0xffff` for the accesses inside the value; `.result = REJECT` with
/// `.errstr = "R1 min value is outside of the allowed memory range"`,
/// `"invalid access to map value pointer, value_size=48 off=4294967295"`,
/// `"invalid access to map value pointer"`, `"... off=536870912"`, `"...
/// off=536870911"` and `"invalid access to map value, value_size=48 off=47
/// size=2"` for the others: the kernel loads the accesses inside the value
/// and ends the load of the rest.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro direct($($name:ident($len:literal) |$value:ident| $body:block)+) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>, $value: &mut [u8; $len]) -> u64 {
                let r0: u64 = 1;
                let _ = r0;
                $body
            }
        )+
    }

    direct! {
        direct_map_access_write_test_1(48) |value| {
            let r1 = value.as_mut_ptr();
            store64(r1, 0, 4242);
            1
        }
        direct_map_access_write_test_2(48) |value| {
            let r1 = value.as_mut_ptr().wrapping_add(8);
            store64(r1, 0, 4242);
            1
        }
        direct_map_access_write_test_3(48) |value| {
            let r1 = value.as_mut_ptr().wrapping_add(8);
            store64(r1, 8, 4242);
            1
        }
        direct_map_access_write_test_4(48) |value| {
            let r1 = value.as_mut_ptr().wrapping_add(40);
            store64(r1, 0, 4242);
            1
        }
        direct_map_access_write_test_5(48) |value| {
            let r1 = value.as_mut_ptr().wrapping_add(32);
            store64(r1, 8, 4242);
            1
        }
        direct_map_access_write_test_6(48) |value| {
            let r1 = value.as_mut_ptr().wrapping_add(40);
            store64(r1, 4, 4242);
            1
        }
        direct_map_access_write_test_7(48) |value| {
            let _ = value;
            ended()
        }
        direct_map_access_write_test_8(48) |value| {
            let r1 = value.as_mut_ptr().wrapping_add(1);
            store64(r1, -1, 4242);
            1
        }
        direct_map_access_write_test_9(48) |value| {
            let _ = value;
            ended()
        }
        direct_map_access_write_test_10(48) |value| {
            let r1 = value.as_mut_ptr().wrapping_add(47);
            store8(r1, 0, 4);
            1
        }
        direct_map_access_write_test_11(48) |value| {
            let _ = value;
            ended()
        }
        direct_map_access_write_test_12(48) |value| {
            let _ = value;
            ended()
        }
        direct_map_access_write_test_13(48) |value| {
            let _ = value;
            ended()
        }
        direct_map_access_write_test_14(48) |value| {
            let r1 = value.as_mut_ptr().wrapping_add(47);
            let r2 = value.as_mut_ptr().wrapping_add(46);
            store16(r2, 0, 0xffff);
            load8(r1, 0)
        }
        direct_map_access_write_test_15(48) |value| {
            let r1 = value.as_mut_ptr().wrapping_add(46);
            let r2 = value.as_mut_ptr().wrapping_add(46);
            store16(r2, 0, 0xffff);
            load16(r1, 0)
        }
        direct_map_access_write_test_16(48) |value| {
            let r1 = value.as_mut_ptr().wrapping_add(46);
            let r2 = value.as_mut_ptr().wrapping_add(47);
            store16(r2, 0, 0xffff);
            load16(r1, 0)
        }
        direct_map_access_write_test_17(48) |value| {
            let r1 = value.as_mut_ptr().wrapping_add(46);
            let r2 = value.as_mut_ptr().wrapping_add(46);
            store16(r2, 1, 0xffff);
            load16(r1, 0)
        }
        direct_map_access_write_test_18(1) |value| {
            let r1 = value.as_mut_ptr();
            store16(r1, 0, 42);
            1
        }
        direct_map_access_write_test_19(1) |value| {
            let r1 = value.as_mut_ptr();
            store8(r1, 0, 42);
            1
        }
        direct_map_access_write_test_20(1) |value| {
            let _ = value;
            ended()
        }
    }

    holds!(
        direct_map_access_write_test_1,
        direct_map_access_write_test_2,
        direct_map_access_write_test_3,
        direct_map_access_write_test_4,
        direct_map_access_write_test_5,
        direct_map_access_write_test_8,
        direct_map_access_write_test_10,
        direct_map_access_write_test_14,
        direct_map_access_write_test_15,
        direct_map_access_write_test_19,
        => [LinuxSafe, XDP]
    );
    breaks!(
        direct_map_access_write_test_6,
        direct_map_access_write_test_7,
        direct_map_access_write_test_9,
        direct_map_access_write_test_11,
        direct_map_access_write_test_12,
        direct_map_access_write_test_13,
        direct_map_access_write_test_16,
        direct_map_access_write_test_17,
        direct_map_access_write_test_18,
        direct_map_access_write_test_20,
        => [LinuxSafe, XDP]
    );
};

/// `verifier/direct_value_access.c:225` to `:330`, "direct map access,
/// invalid insn test 1" to "invalid insn test 9": `r1 = map_value ll`
/// (`BPF_PSEUDO_MAP_VALUE`) or `r1 = map ll` (`BPF_PSEUDO_MAP_FD`) whose
/// halves carry `off = 1`, `off = ~0`, a second-half `src_reg` of 1 or
/// `~0`, or an offset 47 on a map descriptor load. `.result = REJECT` with
/// `.errstr = "invalid bpf_ld_imm64 insn"`, `"BPF_LD_IMM64 uses reserved
/// fields"` and `"unrecognized bpf_ld_imm64 insn"`: the kernel ends each
/// load.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro invalid($($name:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                let _r0: u64 = 1;
                ended()
            }
        )+
    }

    invalid!(
        direct_map_access_invalid_insn_test_1,
        direct_map_access_invalid_insn_test_2,
        direct_map_access_invalid_insn_test_3,
        direct_map_access_invalid_insn_test_4,
        direct_map_access_invalid_insn_test_5,
        direct_map_access_invalid_insn_test_6,
        direct_map_access_invalid_insn_test_7,
        direct_map_access_invalid_insn_test_8,
        direct_map_access_invalid_insn_test_9,
    );

    breaks!(
        direct_map_access_invalid_insn_test_1,
        direct_map_access_invalid_insn_test_2,
        direct_map_access_invalid_insn_test_3,
        direct_map_access_invalid_insn_test_4,
        direct_map_access_invalid_insn_test_5,
        direct_map_access_invalid_insn_test_6,
        direct_map_access_invalid_insn_test_7,
        direct_map_access_invalid_insn_test_8,
        direct_map_access_invalid_insn_test_9,
        => [LinuxSafe, XDP]
    );
};

/// `progs/test_global_percpu_data.c:26` and `:70`, the auxiliary programs
/// `update_percpu_data` and `dump_percpu_data`: the first stores into the
/// per-CPU globals (`struct_data.nums[6] = 0xc0de`, `struct_data.set = 1`,
/// `struct_data.i = 1`, `nums[6] = 0xc0de`, `data = 1`, `set = true`,
/// `cpu_id[0]` the processor number) and increments the `.bss` global
/// `run`; the second, an iterator over the elements of a map, adds the
/// 4-byte word at `num_off` of each of `num_cpus` per-CPU copies of the
/// value, `elem_sz` bytes apart, into `sum`, the three bounds standing in
/// `.rodata`. `SEC("raw_tp/task_rename") __auxiliary` and
/// `SEC("iter/bpf_map_elem") __auxiliary`: the loader loads both programs
/// with the file.
const _: () = {
    #[inline(never)]
    fn update_percpu_data(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        struct_data: &mut [u8; 36],
        nums: &mut [i32; 7],
        data: &mut i32,
        run: &mut i32,
        set: &mut bool,
        cpu_id: &mut [i32; 1],
    ) -> u64 {
        let struct_data = struct_data.as_mut_ptr();
        store32(struct_data, 8 + 6 * 4, 0xc0de);
        store8(struct_data, 0, 1);
        store32(struct_data, 4, 1);
        nums[6] = 0xc0de;
        *data = 1;
        *run = run.wrapping_add(1);
        *set = true;
        cpu_id[0] = low32(bpf_get_smp_processor_id()).cast_signed();
        0
    }

    #[inline(never)]
    fn dump_percpu_data(
        context: &BpfRawTracepointArgs<
            4,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_ITER,
            iter::BpfMapElem,
        >,
        num_cpus: &u32,
        num_off: &i32,
        elem_sz: &i32,
        sum: &mut u32,
        run_iter: &mut bool,
    ) -> u64 {
        let mut pptr = kernel_pointer::<u8>(load64(
            ptr::from_ref(context).cast::<u8>(),
            24,
        ));
        if pptr.is_null() {
            return 0;
        }
        *run_iter = true;
        let mut i: i32 = 0;
        while i.cast_unsigned() < *num_cpus {
            let word =
                load32(pptr, isize::try_from(*num_off).unwrap_or(isize::MIN));
            *sum = sum.wrapping_add(low32(word));
            pptr = pptr.wrapping_offset(
                isize::try_from(*elem_sz).unwrap_or(isize::MIN),
            );
            i = i.wrapping_add(1);
        }
        0
    }

    holds!(update_percpu_data => [LinuxSafe, XDP]);
    pending!(dump_percpu_data => [LinuxSafe, XDP]);
};

/// `progs/test_global_percpu_data.c:43` and `:50`, `verifier_strncmp` and
/// `verifier_snprintf`: the format `"data %d\n"` in the per-CPU global
/// section `.percpu.fmt` stands as the constant string of `bpf_strncmp`
/// against `"test"` and of `bpf_snprintf` into a 128-byte buffer over the
/// per-CPU global `data`. `SEC("?kprobe") __failure __msg("R{{[0-9]+}}
/// points to percpu_array map which cannot be used as const string")`: the
/// kernel ends both loads.
const _: () = {
    #[inline(never)]
    fn verifier_strncmp(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        fmt: &[u8; 8],
    ) -> u64 {
        let test = *b"test\0";
        bpf_strncmp(test.as_ptr(), 5, fmt.as_ptr())
    }

    #[inline(never)]
    fn verifier_snprintf(
        _context: &PtRegs<BPF_PROG_TYPE_KPROBE>,
        fmt: &[u8; 8],
        data: &i32,
    ) -> u64 {
        let args = [i64::from(*data).cast_unsigned()];
        let mut buf = [0_u8; 128];
        let len =
            bpf_snprintf(buf.as_mut_ptr(), 128, fmt.as_ptr(), args.as_ptr(), 8)
                .cast_signed();
        if len > 0 {
            let printk = *b"snprintf: %s\n\0";
            bpf_trace_printk(printk.as_ptr(), 14);
        }
        0
    }

    breaks!(verifier_strncmp, verifier_snprintf => [LinuxSafe, XDP]);
};

/// `verifier/scale.c:1` and `:10`, "scale: scale test 1" and "scale: scale
/// test 2": `bpf_fill_scale1` and `bpf_fill_scale2` write 8192
/// (`MAX_JMP_SEQ`) groups of `call bpf_get_prandom_u32; if r0 == imm goto
/// +2; r1 = r10; *(u64 *)(r1 - 8 * (k % 64 + 1)) = r6`, the context pointer
/// `r6` spilled into one of 64 slots (one of 36 slots, `64 - 4 * 7`, in the
/// innermost of 7 nested local functions for the second program), then `r0
/// = 42` until the program reaches `1000000 - 4 * 8192` instructions (934463
/// and 934449 copies), then `exit`. `.prog_type = BPF_PROG_TYPE_SCHED_CLS`,
/// `.result = ACCEPT`, `.retval = 42`: the kernel loads both programs.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro jumps($r0:ident, $r10:ident, $r6:ident; $($off:literal),+ $(,)?) {
        $(
            $r0 = bpf_get_prandom_u32();
            if $r0 != 0 {
                let r1 = $r10;
                store64(r1, $off, address($r6));
            }
        )+
    }

    #[inline(never)]
    fn scale_scale_test_1(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r6 = context;
        let mut r0: u64;
        // 128 copies of the 64 slots, 8192 groups in all
        rept!([0 0 0 0 0 0 0 1]
            jumps!(r0, r10, r6;
                -16, -24, -32, -40, -48, -56, -64, -72, -80, -88, -96, -104,
                -112, -120, -128, -136, -144, -152, -160, -168, -176, -184,
                -192, -200, -208, -216, -224, -232, -240, -248, -256, -264,
                -272, -280, -288, -296, -304, -312, -320, -328, -336, -344,
                -352, -360, -368, -376, -384, -392, -400, -408, -416, -424,
                -432, -440, -448, -456, -464, -472, -480, -488, -496, -504,
                -512, -8,
            );
        );
        rept!([1 1 1 1 1 1 0 0 0 1 0 0 0 0 1 0 0 1 1 1]
            r0 = 42;
        );
        r0
    }

    #[inline(never)]
    fn nest7(r1: *const u8) -> u64 {
        let mut frame = [0_u8; 288];
        let r10 = frame.as_mut_ptr().wrapping_add(288);
        let r6 = r1;
        let mut r0: u64;
        // 227 copies of the 36 slots, then 20 more groups: 8192 in all
        rept!([1 1 0 0 0 1 1 1]
            jumps!(r0, r10, r6;
                -16, -24, -32, -40, -48, -56, -64, -72, -80, -88, -96, -104,
                -112, -120, -128, -136, -144, -152, -160, -168, -176, -184,
                -192, -200, -208, -216, -224, -232, -240, -248, -256, -264,
                -272, -280, -288, -8,
            );
        );
        jumps!(r0, r10, r6;
            -16, -24, -32, -40, -48, -56, -64, -72, -80, -88, -96, -104, -112,
            -120, -128, -136, -144, -152, -160, -168,
        );
        rept!([1 0 0 0 1 1 0 0 0 1 0 0 0 0 1 0 0 1 1 1]
            r0 = 42;
        );
        r0
    }

    #[rustc_macro_transparency = "semiopaque"]
    macro nest($($name:ident => $next:ident),+ $(,)?) {
        $(
            #[inline(never)]
            fn $name(r1: *const u8) -> u64 {
                $next(r1)
            }
        )+
    }

    nest!(
        nest6 => nest7, nest5 => nest6, nest4 => nest5, nest3 => nest4,
        nest2 => nest3, nest1 => nest2,
    );

    #[inline(never)]
    fn scale_scale_test_2(context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        nest1(context)
    }

    pending!(scale_scale_test_1, scale_scale_test_2 => [LinuxSafe, XDP]);
};

/// `prog_tests/global_data_init.c:267` and `:294`,
/// `global_percpu_data/rdonly_direct_read` and
/// `global_percpu_data/rdonly_direct_write`: a `socket_filter` program loads
/// the value address (`BPF_LD_MAP_VALUE`) of a frozen
/// `BPF_MAP_TYPE_PERCPU_ARRAY` of one 8-byte value the program may only read
/// (`BPF_F_RDONLY_PROG`) and reads its 8 bytes; the second program then
/// stores 0 into them (`BPF_ST_MEM(BPF_DW, BPF_REG_1, 0, 0)`).
/// `ASSERT_GE(prog_fd, 0)` and `ASSERT_LT(prog_fd, 0)` with the log line
/// "write into map forbidden": the kernel loads the read and ends the load of
/// the write.
const _: () = {
    #[inline(never)]
    fn global_percpu_data_rdonly_direct_read(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: &[u8; 8],
    ) -> u64 {
        let r1 = value.as_ptr();
        load64(r1, 0)
    }

    #[inline(never)]
    fn global_percpu_data_rdonly_direct_write(
        _context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>,
        value: &[u8; 8],
    ) -> u64 {
        let r1 = value.as_ptr().cast_mut();
        let r0 = load64(r1, 0);
        store64(r1, 0, 0);
        r0
    }

    holds!(global_percpu_data_rdonly_direct_read => [LinuxSafe, XDP]);
    breaks!(global_percpu_data_rdonly_direct_write => [LinuxSafe, XDP]);
};

/// `progs/test_global_data.c:64`, `load_static_data`: the `tc` program hands
/// the address of each `static` global to `bpf_map_update_elem` at the key
/// its `test_reloc` names, in the order the source spells: the `__u64`
/// globals `num0` to `num6` (`num2`, `num5` and `num6` in `.rodata`) into
/// `result_number` (11 `__u64` values), with `num4 = 1234` stored between
/// the keys 5 and 6; the 32-byte strings `str0` (`.rodata`), `str1` and
/// `str2` into `result_string`, with `str1[5] = 'x'` and the 6 bytes of
/// `"hello"` copied to `&str2[2]` between their keys; the 16-byte `struct
/// foo` globals `struct0` to `struct3` (`a` 0, `b` 4, `c` 8) into
/// `result_struct`; then `&struct0.c` and the `.rodata` `bar` (`~0`) into
/// `result_number` at 9 and 10; it returns `TC_ACT_OK` (0).
/// `prog_tests/global_data.c` states `ASSERT_OK(err, "load program")` on
/// `bpf_prog_test_load` of `test_global_data.bpf.o`: the kernel loads the
/// program.
const _: () = {
    static RESULT_NUMBER: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 11, 0);
    static RESULT_STRING: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 32, 5, 0);
    static RESULT_STRUCT: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 16, 5, 0);

    #[rustc_macro_transparency = "semiopaque"]
    macro test_reloc($map:expr, $num:expr, $var:expr) {{
        let key: u32 = $num;
        bpf_map_update_elem($map, ptr::from_ref(&key).cast(), $var, 0);
    }}

    #[inline(never)]
    fn load_static_data(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        num0: &u64,
        num1: &u64,
        num2: &u64,
        num3: &u64,
        num4: &mut u64,
        num5: &u64,
        num6: &u64,
        str0: &[u8; 32],
        str1: &mut [u8; 32],
        str2: &mut [u8; 32],
        struct0: &[u8; 16],
        struct1: &[u8; 16],
        struct2: &[u8; 16],
        struct3: &[u8; 16],
        bar: &u64,
    ) -> u64 {
        let result_number = &raw const RESULT_NUMBER;
        let result_string = &raw const RESULT_STRING;
        let result_struct = &raw const RESULT_STRUCT;
        test_reloc!(result_number.cast(), 0, ptr::from_ref(num0).cast());
        test_reloc!(result_number.cast(), 1, ptr::from_ref(num1).cast());
        test_reloc!(result_number.cast(), 2, ptr::from_ref(num2).cast());
        test_reloc!(result_number.cast(), 3, ptr::from_ref(num3).cast());
        test_reloc!(result_number.cast(), 4, ptr::from_ref(num4).cast());
        test_reloc!(result_number.cast(), 5, ptr::from_ref(num5).cast());
        *num4 = 1234;
        test_reloc!(result_number.cast(), 6, ptr::from_ref(num4).cast());
        test_reloc!(result_number.cast(), 7, ptr::from_ref(num0).cast());
        test_reloc!(result_number.cast(), 8, ptr::from_ref(num6).cast());
        test_reloc!(result_string.cast(), 0, str0.as_ptr());
        test_reloc!(result_string.cast(), 1, str1.as_ptr());
        test_reloc!(result_string.cast(), 2, str2.as_ptr());
        str1[5] = b'x';
        test_reloc!(result_string.cast(), 3, str1.as_ptr());
        str2[2..8].copy_from_slice(b"hello\0");
        test_reloc!(result_string.cast(), 4, str2.as_ptr());
        test_reloc!(result_struct.cast(), 0, struct0.as_ptr());
        test_reloc!(result_struct.cast(), 1, struct1.as_ptr());
        test_reloc!(result_struct.cast(), 2, struct2.as_ptr());
        test_reloc!(result_struct.cast(), 3, struct3.as_ptr());
        test_reloc!(result_number.cast(), 9, struct0.as_ptr().wrapping_add(8));
        test_reloc!(result_number.cast(), 10, ptr::from_ref(bar).cast());
        0
    }

    pending!(load_static_data => [LinuxSafe, XDP]);
};

/// `progs/test_global_map_resize.c:30`, `:43` and `:56`, `bss_array_sum`,
/// `data_array_sum` and the `struct_ops` program `test_1`: each tracepoint
/// program returns 0 where the frozen `.rodata` `pid` differs from the upper
/// half of `bpf_get_current_pid_tgid()`, stores `percpu_arr[cpu]` (the
/// `.data.percpu_arr` array the loader sizes to one `int` per possible CPU,
/// `cpu` the answer of `bpf_get_smp_processor_id()`) into `sum`, adds the
/// first `bss_array_len` elements of the `.bss` array `array` (the first
/// `data_array_len` elements of the `.data.custom` array `my_array`) to it,
/// stores the `__kconfig` extern `LINUX_KERNEL_VERSION` into `version_sink`
/// and returns 0; `test_1` returns 0. The subtest `global_map_resize_bss`
/// resizes `.bss` to `sizeof(sum)` plus two 4096-byte pages, so `array`
/// holds 2048 `int` and the loader freezes `bss_array_len = 2048` and
/// `data_array_len = 1`; the subtest `global_map_resize_data` resizes
/// `.data.custom` to two pages, so `my_array` holds 2048 `int`, and freezes
/// `bss_array_len = 1` and `data_array_len = 2047`.
/// `prog_tests/global_map_resize.c` states `ASSERT_OK(err,
/// "test_global_map_resize__load")` in both subtests: the kernel loads the
/// three programs in each.
const _: () = {
    const BSS_ARRAY_LEN: usize = 2048;
    const DATA_ARRAY_LEN: usize = 1;

    #[inline(never)]
    fn bss_array_sum(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        pid_tgid: u64,
        percpu_arr: &[i32],
        array: &[i32; 2048],
        sum: &mut i32,
        linux_kernel_version: &i32,
        version_sink: &mut i64,
    ) -> u64 {
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *sum = percpu_arr[offset(bpf_get_smp_processor_id())];
        for i in 0..BSS_ARRAY_LEN {
            *sum = sum.wrapping_add(array[i]);
        }
        *version_sink = i64::from(*linux_kernel_version);
        0
    }

    #[inline(never)]
    fn data_array_sum(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        pid_tgid: u64,
        percpu_arr: &[i32],
        my_array: &[i32; 1],
        sum: &mut i32,
        linux_kernel_version: &i32,
        version_sink: &mut i64,
    ) -> u64 {
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *sum = percpu_arr[offset(bpf_get_smp_processor_id())];
        for i in 0..DATA_ARRAY_LEN {
            *sum = sum.wrapping_add(my_array[i]);
        }
        *version_sink = i64::from(*linux_kernel_version);
        0
    }

    #[inline(never)]
    fn test_1(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    holds!(test_1 => [LinuxSafe, XDP]);
    pending!(bss_array_sum, data_array_sum => [LinuxSafe, XDP]);
};

const _: () = {
    const BSS_ARRAY_LEN: usize = 1;
    const DATA_ARRAY_LEN: usize = 2047;

    #[inline(never)]
    fn bss_array_sum(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        pid_tgid: u64,
        percpu_arr: &[i32],
        array: &[i32; 1],
        sum: &mut i32,
        linux_kernel_version: &i32,
        version_sink: &mut i64,
    ) -> u64 {
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *sum = percpu_arr[offset(bpf_get_smp_processor_id())];
        for i in 0..BSS_ARRAY_LEN {
            *sum = sum.wrapping_add(array[i]);
        }
        *version_sink = i64::from(*linux_kernel_version);
        0
    }

    #[inline(never)]
    fn data_array_sum(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        pid_tgid: u64,
        percpu_arr: &[i32],
        my_array: &[i32; 2048],
        sum: &mut i32,
        linux_kernel_version: &i32,
        version_sink: &mut i64,
    ) -> u64 {
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *sum = percpu_arr[offset(bpf_get_smp_processor_id())];
        for i in 0..DATA_ARRAY_LEN {
            *sum = sum.wrapping_add(my_array[i]);
        }
        *version_sink = i64::from(*linux_kernel_version);
        0
    }

    #[inline(never)]
    fn test_1(
        _context: &BpfRawTracepointArgs<0, BPF_PROG_TYPE_STRUCT_OPS>,
    ) -> u64 {
        0
    }

    holds!(test_1 => [LinuxSafe, XDP]);
    pending!(bss_array_sum, data_array_sum => [LinuxSafe, XDP]);
};

/// `progs/test_rdonly_maps.c:16`, `:33` and `:50`, `skip_loop`, `part_loop`
/// and `full_loop`: each `raw_tracepoint/sys_enter` program walks the
/// `unsigned a[4]` (`{2, 3, 4, 5}`) of the frozen `.rodata` struct
/// `rdonly_values` (20 bytes with its `char _y`) through a pointer `p`,
/// adding each element to `sum` and counting `iters`, while `*p & 1`
/// (`skip_loop`, which stops at once), while `*p < 5` (`part_loop`, three
/// steps) or for the four elements (`full_loop`), then stores 1, `iters` and
/// `sum` into the three `unsigned` fields of the global `res` and returns 0;
/// the kernel reads the frozen values as constants, so each loop ends inside
/// the array. `prog_tests/rdonly_maps.c` states `CHECK(err, "obj_load", "err
/// %d errno %d\n", err, errno)` on `bpf_object__load`: the kernel loads the
/// three programs.
const _: () = {
    static RDONLY_VALUES: [u32; 5] = [2, 3, 4, 5, 0];

    #[inline(never)]
    fn skip_loop(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res: &mut [u32; 3],
    ) -> u64 {
        let mut p = RDONLY_VALUES.as_ptr();
        let mut iters: u32 = 0;
        let mut sum: u32 = 0;
        while low32(load32(p.cast(), 0)) & 1 != 0 {
            iters = iters.wrapping_add(1);
            sum = sum.wrapping_add(low32(load32(p.cast(), 0)));
            p = p.wrapping_add(1);
        }
        res[0] = 1;
        res[1] = iters;
        res[2] = sum;
        0
    }

    #[inline(never)]
    fn part_loop(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res: &mut [u32; 3],
    ) -> u64 {
        let mut p = RDONLY_VALUES.as_ptr();
        let mut iters: u32 = 0;
        let mut sum: u32 = 0;
        while low32(load32(p.cast(), 0)) < 5 {
            iters = iters.wrapping_add(1);
            sum = sum.wrapping_add(low32(load32(p.cast(), 0)));
            p = p.wrapping_add(1);
        }
        res[0] = 1;
        res[1] = iters;
        res[2] = sum;
        0
    }

    #[inline(never)]
    fn full_loop(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        res: &mut [u32; 3],
    ) -> u64 {
        let mut p = RDONLY_VALUES.as_ptr();
        let mut i: i32 = 4;
        let mut iters: u32 = 0;
        let mut sum: u32 = 0;
        while i > 0 {
            iters = iters.wrapping_add(1);
            sum = sum.wrapping_add(low32(load32(p.cast(), 0)));
            p = p.wrapping_add(1);
            i -= 1;
        }
        res[0] = 1;
        res[1] = iters;
        res[2] = sum;
        0
    }

    pending!(skip_loop, part_loop, full_loop => [LinuxSafe, XDP]);
};

/// `progs/test_map_init.c:10`, `sysenter_getpgid`: the
/// `tp/syscalls/sys_enter_getpgid` program takes the upper half of
/// `bpf_get_current_pid_tgid()` as the `int` `cur_pid` and, where it equals
/// the global `inPid`, hands the globals `inKey` and `inValue` to
/// `bpf_map_update_elem` on `hashmap1` (8-byte keys and values, the type
/// the loader sets, `BPF_MAP_TYPE_PERCPU_HASH` or
/// `BPF_MAP_TYPE_LRU_PERCPU_HASH`) with `BPF_NOEXIST` (1); it returns 0.
/// `prog_tests/map_init.c` states `ASSERT_OK(err, "skel_load")` on
/// `test_map_init__load`: the kernel loads the program.
const _: () = {
    static HASHMAP1: BpfMap = BpfMap::new(BPF_MAP_TYPE_PERCPU_HASH, 8, 8, 2, 0);

    #[inline(never)]
    fn sysenter_getpgid(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        in_key: &u64,
        in_value: &u64,
        in_pid: &u32,
        pid_tgid: u64,
    ) -> u64 {
        let hashmap1 = &raw const HASHMAP1;
        let cur_pid = low32(pid_tgid >> 32);
        if cur_pid == *in_pid {
            bpf_map_update_elem(
                hashmap1,
                ptr::from_ref(in_key).cast(),
                ptr::from_ref(in_value).cast(),
                1,
            );
        }
        0
    }

    holds!(sysenter_getpgid => [LinuxSafe, XDP]);
};

/// `progs/test_hash_large_key.c:18`, `bpf_hash_large_key_test`: the
/// `raw_tracepoint/sys_enter` program looks up the key 0 of the per-CPU
/// array `key_map`, whose 4112-byte value `struct bigelement` holds `int a`
/// (0), `char b[4096]` (4) and `long long c` (4104), returns 0 at a null
/// answer, stores 1 into `c` and hands the value as the key of the hash map
/// `hash_map` to `bpf_map_update_elem` with the frame `int` value 42 and
/// `BPF_ANY` (0), returning 0. `prog_tests/hash_large_key.c` states
/// `CHECK(!skel, "skel_open_and_load", "skeleton open/load failed\n")` on
/// `test_hash_large_key__open_and_load()`: the kernel loads the program.
const _: () = {
    static HASH_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4112, 4, 2, 0);

    #[inline(never)]
    fn bpf_hash_large_key_test(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        key: Option<&mut [u8; 4112]>,
    ) -> u64 {
        let hash_map = &raw const HASH_MAP;
        let _zero: i32 = 0;
        let value: i32 = 42;
        let Some(key) = key else {
            return 0;
        };
        store64(key.as_mut_ptr(), 4104, 1);
        if bpf_map_update_elem(
            hash_map,
            key.as_ptr(),
            ptr::from_ref(&value).cast(),
            0,
        )
        .cast_signed()
            != 0
        {
            return 0;
        }
        0
    }

    holds!(bpf_hash_large_key_test => [LinuxSafe, XDP]);
};

/// `progs/test_lookup_and_delete.c:10`, `bpf_lookup_and_delete_test`: the
/// `tp/syscalls/sys_enter_getpgid` program hands the globals `set_key` and
/// `set_value` to `bpf_map_update_elem` on `hash_map` (8-byte keys and
/// values, the type the loader sets) with `BPF_NOEXIST` (1) where the global
/// `set_pid` equals the upper half of `bpf_get_current_pid_tgid()`, and
/// returns 0. `prog_tests/lookup_and_delete.c` states `ASSERT_OK(err,
/// "test_lookup_and_delete__load")`: the kernel loads the program.
const _: () = {
    static HASH_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 2, 0);

    #[inline(never)]
    fn bpf_lookup_and_delete_test(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        set_pid: &u32,
        set_key: &u64,
        set_value: &u64,
        pid_tgid: u64,
    ) -> u64 {
        let hash_map = &raw const HASH_MAP;
        if u64::from(*set_pid) == pid_tgid >> 32 {
            bpf_map_update_elem(
                hash_map,
                ptr::from_ref(set_key).cast(),
                ptr::from_ref(set_value).cast(),
                1,
            );
        }
        0
    }

    holds!(bpf_lookup_and_delete_test => [LinuxSafe, XDP]);
};

/// `progs/test_map_lookup_percpu_elem.c:37`, `sysenter_getuid`: the
/// `tp/syscalls/sys_enter_getuid` program returns 0 where the frozen
/// `my_pid` differs from the upper half of `bpf_get_current_pid_tgid()`,
/// then for each of `percpu_array_map`, `percpu_hash_map` and
/// `percpu_lru_hash_map` writes the map and a zero `sum` into the 16-byte
/// frame struct `read_percpu_elem_ctx` (`map` 0, `sum` 8), runs
/// `bpf_loop(nr_cpus, read_percpu_elem_callback, &map_ctx, 0)` and stores
/// `sum` into its global; the callback looks up the key 0 of `ctx->map` on
/// the CPU `index` with `bpf_map_lookup_percpu_elem` and adds a non-null
/// answer to `ctx->sum`, returning 0. `prog_tests/map_lookup_percpu_elem.c`
/// freezes `nr_cpus` to the count of possible CPUs and states
/// `ASSERT_OK(ret, "test_map_lookup_percpu_elem__load")`: the kernel loads
/// the program.
const _: () = {
    static PERCPU_ARRAY_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1, 0);
    static PERCPU_HASH_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERCPU_HASH, 8, 8, 1, 0);
    static PERCPU_LRU_HASH_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_PERCPU_HASH, 8, 8, 1, 0);

    #[inline(never)]
    extern "C" fn read_percpu_elem_callback(index: u64, ctx: *mut u8) -> i64 {
        let key: u64 = 0;
        let map: *const u8 =
            ptr::with_exposed_provenance(offset(load64(ctx, 0)));
        let value = bpf_map_lookup_percpu_elem(
            map.cast(),
            ptr::from_ref(&key).cast(),
            u64::from(low32(index)),
        );
        if !value.is_null() {
            store64(ctx, 8, load64(ctx, 8).wrapping_add(load64(value, 0)));
        }
        0
    }

    #[inline(never)]
    fn sysenter_getuid(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        nr_cpus: &i32,
        my_pid: &i32,
        pid_tgid: u64,
        percpu_array_elem_sum: &mut u64,
        percpu_hash_elem_sum: &mut u64,
        percpu_lru_hash_elem_sum: &mut u64,
    ) -> u64 {
        let percpu_array_map = &raw const PERCPU_ARRAY_MAP;
        let percpu_hash_map = &raw const PERCPU_HASH_MAP;
        let percpu_lru_hash_map = &raw const PERCPU_LRU_HASH_MAP;
        let mut map_ctx = MaybeUninit::<[u8; 16]>::uninit();
        let ctx = map_ctx.as_mut_ptr().cast::<u8>();
        if i64::from(*my_pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        let nr_loops = nr_cpus.cast_unsigned();
        store64(ctx, 0, address(percpu_array_map));
        store64(ctx, 8, 0);
        bpf_loop(u64::from(nr_loops), read_percpu_elem_callback, ctx, 0);
        *percpu_array_elem_sum = load64(ctx, 8);
        store64(ctx, 0, address(percpu_hash_map));
        store64(ctx, 8, 0);
        bpf_loop(u64::from(nr_loops), read_percpu_elem_callback, ctx, 0);
        *percpu_hash_elem_sum = load64(ctx, 8);
        store64(ctx, 0, address(percpu_lru_hash_map));
        store64(ctx, 8, 0);
        bpf_loop(u64::from(nr_loops), read_percpu_elem_callback, ctx, 0);
        *percpu_lru_hash_elem_sum = load64(ctx, 8);
        0
    }

    pending!(sysenter_getuid => [LinuxSafe, XDP]);
};

/// `progs/htab_update.c:14`, `bpf_obj_cancel_fields`: the
/// `fentry/bpf_obj_cancel_fields` program returns 0 where the upper half of
/// `bpf_get_current_pid_tgid()` differs from the global `pid`, and hands
/// the frame key 0 and the 24-byte frame value `struct val` (`struct
/// bpf_timer t` 0, zeroed, `payload` 16 holding 1) to
/// `bpf_map_update_elem` on the hash map `htab` with `BPF_ANY` (0), storing
/// the answer into the global `update_err`; it returns 0.
/// `prog_tests/htab_update.c` switches the program on and states
/// `ASSERT_TRUE(!err, "htab_update__load")`: the kernel loads the program.
const _: () = {
    /// `struct val` (`progs/htab_update.c`, 24 bytes): `t` 0, `payload` 16.
    #[repr(C)]
    struct Val {
        t: BpfTimer,
        payload: u64,
    }

    static HTAB: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 24, 1, 0).value::<Val>();

    #[inline(never)]
    fn bpf_obj_cancel_fields(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &i32,
        update_err: &mut i32,
        pid_tgid: u64,
    ) -> u64 {
        let htab = &raw const HTAB;
        let key: u32 = 0;
        let mut value = [0_u8; 24];
        store64(value.as_mut_ptr(), 16, 1);
        if pid_tgid >> 32 != i64::from(*pid).cast_unsigned() {
            return 0;
        }
        *update_err = low32(
            bpf_map_update_elem(
                htab,
                ptr::from_ref(&key).cast(),
                value.as_ptr(),
                0,
            )
            .cast_signed()
            .cast_unsigned(),
        )
        .cast_signed();
        0
    }

    holds!(bpf_obj_cancel_fields => [LinuxSafe, XDP]);
};

/// `progs/test_mmap.c:28`, `test_mmap`: the `raw_tracepoint/sys_enter`
/// program copies the `.bss` `in_val` into `out_val`, hands the address of
/// `in_val` to `bpf_map_update_elem` at the key 2 of the mmapable array
/// `data_map` (`__u64` values), stores twice the value at the key 0 into
/// the key 1 where the lookup answers non-null, and stores `in_val * 3` at
/// the key `far` (1500); it returns 0. `prog_tests/mmap.c` sets the
/// `max_entries` of `rdonly_map` and `data_map` and states `CHECK(err != 0,
/// "skel_load", "skeleton load failed\n")` on `test_mmap__load`: the kernel
/// loads the program.
const _: () = {
    static DATA_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 0, BPF_F_MMAPABLE);

    #[inline(never)]
    fn test_mmap(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        in_val: &u64,
        out_val: &mut u64,
    ) -> u64 {
        let data_map = &raw const DATA_MAP;
        let zero: i32 = 0;
        let one: i32 = 1;
        let two: i32 = 2;
        let far: i32 = 1500;
        *out_val = *in_val;
        bpf_map_update_elem(
            data_map,
            ptr::from_ref(&two).cast(),
            ptr::from_ref(in_val).cast(),
            0,
        );
        let p = bpf_map_lookup_elem(data_map, ptr::from_ref(&zero).cast());
        if !p.is_null() {
            let val = load64(p, 0).wrapping_mul(2);
            bpf_map_update_elem(
                data_map,
                ptr::from_ref(&one).cast(),
                ptr::from_ref(&val).cast(),
                0,
            );
        }
        let val = in_val.wrapping_mul(3);
        bpf_map_update_elem(
            data_map,
            ptr::from_ref(&far).cast(),
            ptr::from_ref(&val).cast(),
            0,
        );
        0
    }

    holds!(test_mmap => [LinuxSafe, XDP]);
};

/// `progs/test_skeleton.c:71`, `handler`: the `raw_tp/sys_enter` program
/// copies the `.data` globals `in1` (`int`) and `in2` (`long long`), the
/// `.bss` globals `in3` (`char`), `in4` (`long long`) and `in5` (the
/// 12-byte packed `struct s`: `a` 0, `b` 4) into `out1` to `out5`, the
/// frozen `.rodata` `in.in6` (14) into `out6`, the `.kconfig` externs
/// `CONFIG_BPF_SYSCALL` (`bool`) and `LINUX_KERNEL_VERSION` (`int`) into
/// `bpf_syscall` and `kern_ver`, the `in_dynarr_sz` (4) entries of the
/// frozen `.rodata.dyn` `in_dynarr` (10, 11, 12, 13) into the `.data.dyn`
/// `out_dynarr`, and the `.data.read_mostly` `read_mostly_var` into
/// `out_mostly_var`; it stores 123 into the last byte of the 16 MiB `.bss`
/// `huge_arr` and hands the `.data.non_mmapable` globals `zero_key` and
/// `zero_value` (the 12-byte `struct my_value`) to `bpf_map_update_elem` on
/// `my_map` with `BPF_ANY` (0), returning 0. `prog_tests/skeleton.c` sets
/// `in.in6 = 14`, `in_dynarr_sz = 4` and `in_dynarr[i] = i + 10` and states
/// `CHECK(err, "skel_load", "failed to load skeleton: %d\n", err)` on
/// `test_skeleton__load`: the kernel loads the program.
const _: () = {
    static MY_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 12, 1, 0);

    const IN6: i32 = 14;
    const IN_DYNARR_SZ: usize = 4;
    const IN_DYNARR: [i32; 4] = [10, 11, 12, 13];

    #[inline(never)]
    fn handler(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        in1: &i32,
        in2: &i64,
        in3: &u8,
        in4: &i64,
        in5: &[u8; 12],
        out1: &mut i32,
        out2: &mut i64,
        out3: &mut u8,
        out4: &mut i64,
        out5: &mut [u8; 12],
        out6: &mut i32,
        config_bpf_syscall: &bool,
        linux_kernel_version: &i32,
        bpf_syscall: &mut bool,
        kern_ver: &mut i32,
        out_dynarr: &mut [i32; 4],
        read_mostly_var: &i32,
        out_mostly_var: &mut i32,
        huge_arr: &mut [u8; 16 * 1024 * 1024],
        zero_key: &i32,
        zero_value: &[u8; 12],
    ) -> u64 {
        let my_map = &raw const MY_MAP;
        *out1 = *in1;
        *out2 = *in2;
        *out3 = *in3;
        *out4 = *in4;
        *out5 = *in5;
        *out6 = IN6;
        *bpf_syscall = *config_bpf_syscall;
        *kern_ver = *linux_kernel_version;
        let mut i: usize = 0;
        while i < IN_DYNARR_SZ {
            out_dynarr[i] = IN_DYNARR[i];
            i += 1;
        }
        *out_mostly_var = *read_mostly_var;
        huge_arr[16 * 1024 * 1024 - 1] = 123;
        bpf_map_update_elem(
            my_map,
            ptr::from_ref(zero_key).cast(),
            zero_value.as_ptr(),
            0,
        );
        0
    }

    holds!(handler => [LinuxSafe, XDP]);
};

/// `progs/test_subskeleton.c:20` and `progs/test_subskeleton_lib.c:44` and
/// `:56`, `handler1`, `lib_perf_handler` and the global function
/// `lib_routine`, linked into one object with `progs/test_subskeleton_lib2.c`
/// (the `.data` `var6 = 6` and the hash map `map2`): the `raw_tp/sys_enter`
/// program reads the `.kconfig` `CONFIG_BPF_SYSCALL` and stores `lib_routine()
/// * rovar1` into `out1`, the frozen `.rodata` `rovar1` at 10; the global
/// function reads `CONFIG_BPF_SYSCALL`, hands the frame key 1 and value 2 to
/// `bpf_map_update_elem` on `map2` with `BPF_ANY` (0), and stores `var1 +
/// var2 + var3.var3_1 + var3.var3_2 + var5 + var6` into `libout1` and
/// returns it, the frozen `var1` at 1, the volatile `.data` `var2` at 1, the
/// 16-byte `.bss` `var3` (`var3_1` 0, `var3_2` 8), the `.data` `var5` at 5
/// (the strong definition of `progs/test_subskeleton.c`); the `perf_event`
/// program returns 0. `prog_tests/subskeleton.c` sets `rovar1 = 10` and
/// `var1 = 1` and states `ASSERT_OK(err, "skel_load")` on
/// `test_subskeleton__load` and `ASSERT_OK(err, "obj_load")` on
/// `bpf_object__load`: the kernel loads the programs.
const _: () = {
    static MAP2: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 16, 0);

    const ROVAR1: i32 = 10;
    const VAR1: i32 = 1;
    static CONFIG_BPF_SYSCALL: bool = true;
    static mut VAR2: i32 = 1;
    static mut VAR3: [u8; 16] = [0; 16];
    static mut VAR5: i32 = 5;
    static mut VAR6: i32 = 6;
    static mut LIBOUT1: i32 = 0;

    #[inline(never)]
    fn lib_routine() -> i32 {
        global();
        let map2 = &raw const MAP2;
        let key: u32 = 1;
        let value: u32 = 2;
        let _config_bpf_syscall = CONFIG_BPF_SYSCALL;
        bpf_map_update_elem(
            map2,
            ptr::from_ref(&key).cast(),
            ptr::from_ref(&value).cast(),
            0,
        );
        let var2 = &raw const VAR2;
        let var3 = (&raw const VAR3).cast::<u8>();
        let var5 = &raw const VAR5;
        let var6 = &raw const VAR6;
        let libout1 = &raw mut LIBOUT1;
        // SAFETY: `var2`, `var5`, `var6` and `libout1` name the globals of
        // the program, which the global function reads and writes alone.
        unsafe {
            let sum = i64::from(VAR1)
                .wrapping_add(i64::from(*var2))
                .wrapping_add(i64::from(low32(load32(var3, 0)).cast_signed()))
                .wrapping_add(load64(var3, 8).cast_signed())
                .wrapping_add(i64::from(*var5))
                .wrapping_add(i64::from(*var6));
            *libout1 = low32(sum.cast_unsigned()).cast_signed();
            *libout1
        }
    }

    #[inline(never)]
    fn handler1(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        config_bpf_syscall: &bool,
        out1: &mut i32,
    ) -> u64 {
        let _config_bpf_syscall = *config_bpf_syscall;
        *out1 = lib_routine().wrapping_mul(ROVAR1);
        0
    }

    #[inline(never)]
    fn lib_perf_handler(
        _ctx: &BpfPerfEventData<BPF_PROG_TYPE_PERF_EVENT>,
    ) -> u64 {
        0
    }

    holds!(lib_perf_handler => [LinuxSafe, XDP]);
    holds!(handler1 => [LinuxSafe, XDP]);
};

/// `progs/linked_vars1.c:39` and `progs/linked_vars2.c:39`, `handler1` and
/// `handler2`, linked into one object: `handler1` stores the sum of the
/// `.bss` `input_bss1`, `input_bss2` and `input_bss_weak` its `__noinline`
/// local function `get_bss_res` answers into `output_bss1`, the sum of the
/// `.data` `input_data1` (1), `input_data2` (2) and the winning
/// `input_data_weak` (10) into `output_data1`, the sum of the frozen
/// `.rodata` `input_rodata1` (11), `input_rodata2` (22) and the winning
/// `input_rodata_weak` (100) into `output_rodata1`, and the `long` sum of
/// the `.kconfig` `LINUX_KERNEL_VERSION` and `CONFIG_BPF_SYSCALL` and the
/// address of the weak `__ksym` `bpf_link_fops` into `output_sink1`;
/// `handler2` stores the same sums, its local function `get_data_res`
/// summing the `.data` globals, and the `int` sum of the two `.kconfig`
/// externs and the address of the `__ksym` `__start_BTF` into
/// `output_sink2`; each returns 0. `prog_tests/linked_vars.c` sets
/// `input_bss1 = 1000`, `input_bss2 = 2000` and `input_bss_weak = 3000` and
/// states `ASSERT_OK(err, "skel_load")` on `linked_vars__load`: the kernel
/// loads the two programs.
const _: () = {
    const INPUT_RODATA1: i32 = 11;
    const INPUT_RODATA2: i32 = 22;
    const INPUT_RODATA_WEAK: i32 = 100;

    #[inline(never)]
    fn get_bss_res(
        input_bss1: &i32,
        input_bss2: &i32,
        input_bss_weak: &i32,
    ) -> i32 {
        input_bss1
            .wrapping_add(*input_bss2)
            .wrapping_add(*input_bss_weak)
    }

    #[inline(never)]
    fn get_data_res(
        input_data1: &i32,
        input_data2: &i32,
        input_data_weak: &i32,
    ) -> i32 {
        input_data1
            .wrapping_add(*input_data2)
            .wrapping_add(*input_data_weak)
    }

    #[inline(never)]
    fn handler1(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        input_bss1: &i32,
        input_bss2: &i32,
        input_bss_weak: &i32,
        input_data1: &i32,
        input_data2: &i32,
        input_data_weak: &i32,
        linux_kernel_version: &i32,
        config_bpf_syscall: &bool,
        bpf_link_fops: &u8,
        output_bss1: &mut i32,
        output_data1: &mut i32,
        output_rodata1: &mut i32,
        output_sink1: &mut i64,
    ) -> u64 {
        *output_bss1 = get_bss_res(input_bss1, input_bss2, input_bss_weak);
        *output_data1 = input_data1
            .wrapping_add(*input_data2)
            .wrapping_add(*input_data_weak);
        *output_rodata1 = INPUT_RODATA1
            .wrapping_add(INPUT_RODATA2)
            .wrapping_add(INPUT_RODATA_WEAK);
        *output_sink1 = i64::from(*linux_kernel_version)
            .wrapping_add(i64::from(*config_bpf_syscall))
            .wrapping_add(address(bpf_link_fops).cast_signed());
        0
    }

    #[inline(never)]
    fn handler2(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        input_bss1: &i32,
        input_bss2: &i32,
        input_bss_weak: &i32,
        input_data1: &i32,
        input_data2: &i32,
        input_data_weak: &i32,
        linux_kernel_version: &i32,
        config_bpf_syscall: &bool,
        start_btf: &u8,
        output_bss2: &mut i32,
        output_data2: &mut i32,
        output_rodata2: &mut i32,
        output_sink2: &mut i32,
    ) -> u64 {
        *output_bss2 = input_bss1
            .wrapping_add(*input_bss2)
            .wrapping_add(*input_bss_weak);
        *output_data2 = get_data_res(input_data1, input_data2, input_data_weak);
        *output_rodata2 = INPUT_RODATA1
            .wrapping_add(INPUT_RODATA2)
            .wrapping_add(INPUT_RODATA_WEAK);
        let sink = i64::from(*linux_kernel_version)
            .wrapping_add(i64::from(*config_bpf_syscall))
            .wrapping_add(address(start_btf).cast_signed());
        *output_sink2 = low32(sink.cast_unsigned()).cast_signed();
        0
    }

    pending!(handler1, handler2 => [LinuxSafe, XDP]);
};

/// `progs/test_static_linked1.c:22`, `handler1`, linked into one object
/// with `progs/test_static_linked2.c`: the `raw_tp/sys_enter` program
/// stores `subprog(rovar1) + static_var1 + static_var2` into `var1`, its
/// `static __noinline` `subprog` answering `x * 2`, the frozen `.rodata`
/// `rovar1` at 1 and the volatile `.data` statics `static_var1` (`long`, 2)
/// and `static_var2` (`int`, 3), returning 0. `prog_tests/static_linked.c`
/// sets `rovar1 = 1` and `rovar2 = 4` and states `ASSERT_OK(err,
/// "skel_load")` on `test_static_linked__load`: the kernel loads the
/// program.
const _: () = {
    const ROVAR1: i32 = 1;

    #[inline(never)]
    fn subprog(x: i32) -> i32 {
        x.wrapping_mul(2)
    }

    #[inline(never)]
    fn handler1(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        static_var1: &i64,
        static_var2: &i32,
        var1: &mut i32,
    ) -> u64 {
        let sum = i64::from(subprog(ROVAR1))
            .wrapping_add(*static_var1)
            .wrapping_add(i64::from(*static_var2));
        *var1 = low32(sum.cast_unsigned()).cast_signed();
        0
    }

    holds!(handler1 => [LinuxSafe, XDP]);
};

/// `progs/test_static_linked2.c:22`, `handler2`, linked into one object
/// with `progs/test_static_linked1.c`: the `raw_tp/sys_enter` program
/// stores `subprog(rovar2) + static_var1 + static_var2` into `var2`, its
/// `static __noinline` `subprog` answering `x * 3` of the `int` the `long`
/// `rovar2` narrows to, the frozen `.rodata` `rovar2` at 4 and the volatile
/// `.data` statics `static_var1` (`int`, 5) and `static_var2` (`int`, 6),
/// returning 0. `prog_tests/static_linked.c` states `ASSERT_OK(err,
/// "skel_load")` on `test_static_linked__load`: the kernel loads the
/// program.
const _: () = {
    const ROVAR2: i64 = 4;

    #[inline(never)]
    fn subprog(x: i32) -> i32 {
        x.wrapping_mul(3)
    }

    #[inline(never)]
    fn handler2(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        static_var1: &i32,
        static_var2: &i32,
        var2: &mut i32,
    ) -> u64 {
        *var2 = subprog(low32(ROVAR2.cast_unsigned()).cast_signed())
            .wrapping_add(*static_var1)
            .wrapping_add(*static_var2);
        0
    }

    holds!(handler2 => [LinuxSafe, XDP]);
};

/// `progs/linked_maps1.c:45` and `:60` and `progs/linked_maps2.c:39` and
/// `:54`, `handler_enter1`, `handler_exit1`, `handler_enter2` and
/// `handler_exit2`, linked into one object: each `raw_tp/sys_enter` program
/// hands its key (1 or 2) and value (1 or 2) to `bpf_map_update_elem` on
/// the array `map2` and the winning array `map_weak` (`int` keys and
/// values), and the 8-byte `struct my_key` of its key and `struct
/// my_value` (1000 or 2000) on the hash `map1`; each `raw_tp/sys_exit`
/// program looks up the key of the other file in the three maps and stores
/// each non-null answer (`value_struct->x`, `*val`) into `output_first`,
/// `output_second` and `output_weak` of its file; each returns 0.
/// `prog_tests/linked_maps.c` states `ASSERT_OK_PTR(skel, "skel_open")` on
/// `linked_maps__open_and_load`: the kernel loads the four programs.
const _: () = {
    static MAP1: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 16, 0);
    static MAP2: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 8, 0);
    static MAP_WEAK: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 16, 0);

    #[inline(always)]
    fn enter(x: i32, v: i64) {
        let map1 = &raw const MAP1;
        let map2 = &raw const MAP2;
        let map_weak = &raw const MAP_WEAK;
        let key: i32 = x;
        let val: i32 = x;
        let key_struct: i64 = i64::from(x);
        let val_struct: i64 = v;
        bpf_map_update_elem(
            map1,
            ptr::from_ref(&key_struct).cast(),
            ptr::from_ref(&val_struct).cast(),
            0,
        );
        bpf_map_update_elem(
            map2,
            ptr::from_ref(&key).cast(),
            ptr::from_ref(&val).cast(),
            0,
        );
        bpf_map_update_elem(
            map_weak,
            ptr::from_ref(&key).cast(),
            ptr::from_ref(&val).cast(),
            0,
        );
    }

    #[inline(always)]
    fn exit(
        x: i32,
        output_first: &mut i32,
        output_second: &mut i32,
        output_weak: &mut i32,
    ) {
        let map1 = &raw const MAP1;
        let map2 = &raw const MAP2;
        let map_weak = &raw const MAP_WEAK;
        let key: i32 = x;
        let key_struct: i64 = i64::from(x);
        let value_struct =
            bpf_map_lookup_elem(map1, ptr::from_ref(&key_struct).cast());
        if !value_struct.is_null() {
            *output_first = low32(load64(value_struct, 0)).cast_signed();
        }
        let val = bpf_map_lookup_elem(map2, ptr::from_ref(&key).cast());
        if !val.is_null() {
            *output_second = low32(load32(val, 0)).cast_signed();
        }
        let val = bpf_map_lookup_elem(map_weak, ptr::from_ref(&key).cast());
        if !val.is_null() {
            *output_weak = low32(load32(val, 0)).cast_signed();
        }
    }

    #[inline(never)]
    fn handler_enter1(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        enter(1, 1000);
        0
    }

    #[inline(never)]
    fn handler_exit1(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        output_first1: &mut i32,
        output_second1: &mut i32,
        output_weak1: &mut i32,
    ) -> u64 {
        exit(2, output_first1, output_second1, output_weak1);
        0
    }

    #[inline(never)]
    fn handler_enter2(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        enter(2, 2000);
        0
    }

    #[inline(never)]
    fn handler_exit2(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
        output_first2: &mut i32,
        output_second2: &mut i32,
        output_weak2: &mut i32,
    ) -> u64 {
        exit(1, output_first2, output_second2, output_weak2);
        0
    }

    holds!(handler_enter1, handler_exit1, handler_enter2, handler_exit2 => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/lru_bug.c:21` and `:31`, `printk` and `nanosleep`: the value of the
/// one-entry LRU hash `lru_map` reads as the 8 bytes of `struct map_value`,
/// the `__kptr_untrusted` field `ptr` 0. The `fentry/bpf_ktime_get_ns`
/// program hands the zeroed frame value to `bpf_map_update_elem` at the key
/// 0 where the global `pid` equals the `pid` of `bpf_get_current_task_btf()`;
/// the `fentry/do_nanosleep` program updates the key 0 with a zeroed value,
/// looks it up, returns 0 at a null answer, deletes the key, stores the
/// current task into `v->ptr`, its `pid` into `pid`, calls
/// `bpf_ktime_get_ns()` and stores `!v->ptr` into `result`; each returns 0.
/// `prog_tests/lru_bug.c` states `ASSERT_OK_PTR(skel,
/// "lru_bug__open_and_load")`: the kernel loads the two programs.
const _: () = {
    /// `struct map_value` (`progs/lru_bug.c`, 8 bytes): `ptr` 0.
    #[repr(C)]
    struct MapValue {
        ptr: KptrUntrusted<kernel::TaskStruct>,
    }

    static LRU_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LRU_HASH, 4, 8, 1, 0).value::<MapValue>();

    #[inline(never)]
    fn printk(
        _context: &BpfRawTracepointArgs<
            0,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &i32,
    ) -> u64 {
        let lru_map = &raw const LRU_MAP;
        let v = [0_u8; 8];
        if *pid == bpf_get_current_task_btf().pid {
            let key: i32 = 0;
            bpf_map_update_elem(
                lru_map,
                ptr::from_ref(&key).cast(),
                v.as_ptr(),
                0,
            );
        }
        0
    }

    #[inline(never)]
    fn nanosleep(
        _context: &BpfRawTracepointArgs<
            2,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        pid: &mut i32,
        result: &mut i32,
    ) -> u64 {
        let lru_map = &raw const LRU_MAP;
        let val = [0_u8; 8];
        let key: i32 = 0;
        bpf_map_update_elem(
            lru_map,
            ptr::from_ref(&key).cast(),
            val.as_ptr(),
            0,
        );
        let key: i32 = 0;
        let v = bpf_map_lookup_elem(lru_map, ptr::from_ref(&key).cast());
        if v.is_null() {
            return 0;
        }
        let key: i32 = 0;
        bpf_map_delete_elem(lru_map, ptr::from_ref(&key).cast());
        let current = bpf_get_current_task_btf();
        store64(v, 0, address(ptr::from_ref(current)));
        *pid = current.pid;
        bpf_ktime_get_ns();
        *result = i32::from(load_kptr(v, 0).is_null());
        0
    }

    holds!(printk => [LinuxSafe, XDP]);
    pending!(nanosleep => [LinuxSafe, XDP]);
};

/// `progs/set_global_vars.c:80`, `test_set_globals`: the `socket` program
/// reads the frozen `.rodata` globals `var_s64`, `var_u64`, `var_s32`,
/// `var_u32`, `var_s16`, `var_u16`, `var_s8`, `var_u8`, `var_ea`, `var_eb`,
/// `var_ec`, `var_b`, `struct1[2].struct2[1][2].u.var_u8[2]`,
/// `union1.var_u16`, `arr[3]`, `arr[EA2]`, `enum_arr[EC2]`,
/// `three_d[31][7][EA2]`, `struct1[2].struct2[1][2].u.mat[5][3]` and
/// `struct11[7][5].struct2[0][1].u.mat[3][0]` in that order into the
/// volatile frame `__s8 a`, each narrowed to its low 8 bits, and returns
/// `a`. `prog_tests/test_veristat.c` loads the object through `veristat -G
/// ... -vl2` and states the log of the load (`__CHECK_STR("=0xf000000000000001
/// ", ...)` to `__CHECK_STR("=175 ", ...)`): `test_set_global_vars_succeeds`
/// sets `var_s64 = 0xf000000000000001`, `var_u64 = 0xfedcba9876543210`,
/// `var_s32 = -0x80000000`, `var_u32 = 0x76543210`, `var_s16 = -32768`,
/// `var_u16 = 60652`, `var_s8 = -128`, `var_u8 = 255`, `var_ea = EA2` (11),
/// `var_eb = EB2` (12), `var_ec = EC2` (13), `var_b = 1`, the `var_u8[2]`
/// at 170, both bytes of `union1` at `0xaa`, `arr[3]` at 171, `arr[EA2]` at
/// 172, `enum_arr[EC2]` at `EA3` (10), `three_d[31][7][EA2]` at 173 and the
/// two `mat` entries at 174 and 175; `test_set_global_vars_from_file_succeeds`
/// sets `var_s16 = -32768` and `var_u16 = 60652` from a file and keeps the
/// initial values of the others (`-1` for the signed scalars and `union1`,
/// 0 for the rest). The kernel loads the program under both settings.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro test_set_globals(
        $(
            $line:literal,
            $name:ident,
            $var_s64:expr,
            $var_u64:expr,
            $var_s32:expr,
            $var_u32:expr,
            $var_s16:expr,
            $var_u16:expr,
            $var_s8:expr,
            $var_u8:expr,
            $var_ea:expr,
            $var_eb:expr,
            $var_ec:expr,
            $var_b:expr,
            $struct1_var_u8:expr,
            $union1:expr,
            $arr_3:expr,
            $arr_ea2:expr,
            $enum_arr_ec2:expr,
            $three_d:expr,
            $struct1_mat:expr,
            $struct11_mat:expr;
        )+
    ) {
        $(
            #[inline(never)]
            fn $name(_context: &SkBuff<BPF_PROG_TYPE_SOCKET_FILTER>) -> u64 {
                const VAR_S64: i64 = $var_s64;
                const VAR_U64: u64 = $var_u64;
                const VAR_S32: i32 = $var_s32;
                const VAR_U32: u32 = $var_u32;
                const VAR_S16: i16 = $var_s16;
                const VAR_U16: u16 = $var_u16;
                const VAR_S8: i8 = $var_s8;
                const VAR_U8: u8 = $var_u8;
                const VAR_EA: u32 = $var_ea;
                const VAR_EB: u64 = $var_eb;
                const VAR_EC: i64 = $var_ec;
                const VAR_B: bool = $var_b;
                const STRUCT1_VAR_U8: u8 = $struct1_var_u8;
                const UNION1: u16 = $union1;
                const ARR_3: i32 = $arr_3;
                const ARR_EA2: i32 = $arr_ea2;
                const ENUM_ARR_EC2: u32 = $enum_arr_ec2;
                const THREE_D: i32 = $three_d;
                const STRUCT1_MAT: i32 = $struct1_mat;
                const STRUCT11_MAT: i32 = $struct11_mat;
                let _a = low8(VAR_S64.cast_unsigned()).cast_signed();
                let _a = low8(VAR_U64).cast_signed();
                let _a = low8(u64::from(VAR_S32.cast_unsigned())).cast_signed();
                let _a = low8(u64::from(VAR_U32)).cast_signed();
                let _a = low8(u64::from(VAR_S16.cast_unsigned())).cast_signed();
                let _a = low8(u64::from(VAR_U16)).cast_signed();
                let _a = VAR_S8;
                let _a = VAR_U8.cast_signed();
                let _a = low8(u64::from(VAR_EA)).cast_signed();
                let _a = low8(VAR_EB).cast_signed();
                let _a = low8(VAR_EC.cast_unsigned()).cast_signed();
                let _a = i8::from(VAR_B);
                let _a = STRUCT1_VAR_U8.cast_signed();
                let _a = low8(u64::from(UNION1)).cast_signed();
                let _a = low8(u64::from(ARR_3.cast_unsigned())).cast_signed();
                let _a = low8(u64::from(ARR_EA2.cast_unsigned())).cast_signed();
                let _a = low8(u64::from(ENUM_ARR_EC2)).cast_signed();
                let _a = low8(u64::from(THREE_D.cast_unsigned())).cast_signed();
                let _a =
                    low8(u64::from(STRUCT1_MAT.cast_unsigned())).cast_signed();
                let a =
                    low8(u64::from(STRUCT11_MAT.cast_unsigned())).cast_signed();
                i64::from(a).cast_unsigned()
            }
        )+
    }

    test_set_globals! {
        56, test_set_global_vars_succeeds,
            0xf000000000000001_u64.cast_signed(), 0xfedcba9876543210,
            -0x80000000, 0x76543210, -32768, 60652, -128, 255, 11, 12, 13,
            true, 170, 0xaaaa, 171, 172, 10, 173, 174, 175;
        111, test_set_global_vars_from_file_succeeds,
            -1, 0, -1, 0, -32768, 60652, -1, 0, 0, 0, 0, false, 0,
            0xffff, 0, 0, 0, 0, 0, 0;
    }

    holds!(
        test_set_global_vars_succeeds,
        test_set_global_vars_from_file_succeeds,
        => [LinuxSafe, XDP]
    );
};

/// `progs/bloom_filter_map.c:56` and `:75`, `inner_map` and `check_bloom`:
/// each `fentry` program of `sys_getpgid` writes a map into the 8-byte frame
/// `struct callback_ctx` (`map` 0) and hands `check_elem` to
/// `bpf_for_each_map_elem` over the 1000-entry array `map_random_data`
/// (`__u32` values): `inner_map` writes the inner bloom filter map that the
/// lookup of the key 0 of the array of maps `outer_map` answers, setting
/// bit 2 of the global `error` and returning 0 at a null answer, and
/// `check_bloom` writes `&map_bloom`; the callback hands `data->map` and the
/// value pointer to `bpf_map_peek_elem`, setting bit 1 of `error` and
/// returning 1 at a nonzero answer, 0 otherwise; each program returns 0.
/// `prog_tests/bloom_filter_map.c` states `ASSERT_OK_PTR(skel,
/// "bloom_filter_map__open_and_load")`: the kernel loads the two programs.
const _: () = {
    static MAP_BLOOM: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_BLOOM_FILTER, 0, 4, 10000, 0).extra(5);

    static MAP_RANDOM_DATA: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1000, 0);

    static OUTER_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1, 0).inner(&MAP_BLOOM);

    static mut ERROR: i32 = 0;

    #[repr(C)]
    struct CallbackCtx {
        map: *const BpfMap,
    }

    #[inline(never)]
    extern "C" fn check_elem(
        _map: *const BpfMap,
        _key: *const u8,
        val: *mut u8,
        data: *mut u8,
    ) -> i64 {
        // SAFETY: `data` names the `struct callback_ctx` of the frame of the
        // program that hands it to `bpf_for_each_map_elem`.
        let map = unsafe { (*data.cast::<CallbackCtx>()).map };
        let err = bpf_map_peek_elem(map, val).cast_signed();
        if err != 0 {
            let error = &raw mut ERROR;
            // SAFETY: `error` names the global `error` of the program.
            unsafe { *error |= 1 };
            return 1;
        }
        0
    }

    #[inline(never)]
    fn inner_map(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let outer_map = &raw const OUTER_MAP;
        let map_random_data = &raw const MAP_RANDOM_DATA;
        let mut data = MaybeUninit::<CallbackCtx>::uninit();
        let key: i32 = 0;
        let inner_map =
            bpf_map_lookup_elem(outer_map, ptr::from_ref(&key).cast());
        if inner_map.is_null() {
            let error = &raw mut ERROR;
            // SAFETY: `error` names the global `error` of the program.
            unsafe { *error |= 2 };
            return 0;
        }
        data.write(CallbackCtx {
            map: inner_map.cast(),
        });
        bpf_for_each_map_elem(
            map_random_data,
            check_elem,
            data.as_mut_ptr().cast(),
            0,
        );
        0
    }

    #[inline(never)]
    fn check_bloom(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
    ) -> u64 {
        let map_bloom = &raw const MAP_BLOOM;
        let map_random_data = &raw const MAP_RANDOM_DATA;
        let mut data = MaybeUninit::<CallbackCtx>::uninit();
        data.write(CallbackCtx { map: map_bloom });
        bpf_for_each_map_elem(
            map_random_data,
            check_elem,
            data.as_mut_ptr().cast(),
            0,
        );
        0
    }

    pending!(inner_map, check_bloom => [LinuxSafe, XDP]);
};

/// `progs/test_queue_stack_map.h:28`, `_test` of `progs/test_queue_map.c`
/// (`MAP_TYPE` `BPF_MAP_TYPE_QUEUE`): the `tc` program returns
/// `TC_ACT_SHOT` (2) where the 14 bytes of the Ethernet header or the 20
/// bytes of the IPv4 header past them end past `data_end`, pops `map_in`
/// (`__u32` values) into the frame `value`, returning `TC_ACT_SHOT` at a
/// nonzero answer, stores `value` into `iph->daddr` (30), pushes
/// `&iph->saddr` (26), a packet pointer, into `map_out`, returning
/// `TC_ACT_SHOT` at a nonzero answer, and returns `TC_ACT_OK` (0).
/// `prog_tests/queue_stack_map.c` states `CHECK_FAIL(err)` on
/// `bpf_prog_test_load` of `test_queue_map.bpf.o`: the kernel loads the
/// program.
const _: () = {
    static MAP_IN: BpfMap = BpfMap::new(BPF_MAP_TYPE_QUEUE, 0, 4, 32, 0);
    static MAP_OUT: BpfMap = BpfMap::new(BPF_MAP_TYPE_QUEUE, 0, 4, 32, 0);

    #[inline(never)]
    fn _test(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let map_in = &raw const MAP_IN;
        let map_out = &raw const MAP_OUT;
        let range = packet.as_mut_ptr_range();
        let data = range.start;
        let data_end = range.end;
        if data.wrapping_add(14) > data_end {
            return 2;
        }
        let iph = data.wrapping_add(14);
        if iph.wrapping_add(20) > data_end {
            return 2;
        }
        let mut value: u32 = 0;
        let err = bpf_map_pop_elem(map_in, ptr::from_mut(&mut value).cast())
            .cast_signed();
        if err != 0 {
            return 2;
        }
        store32(iph, 16, u64::from(value));
        let err =
            bpf_map_push_elem(map_out, iph.wrapping_add(12), 0).cast_signed();
        if err != 0 {
            return 2;
        }
        0
    }

    pending!(_test => [LinuxSafe, XDP]);
};

/// `progs/test_queue_stack_map.h:28`, `_test` of `progs/test_stack_map.c`
/// (`MAP_TYPE` `BPF_MAP_TYPE_STACK`): the program of the block above on two
/// stack maps. `prog_tests/queue_stack_map.c` states `CHECK_FAIL(err)` on
/// `bpf_prog_test_load` of `test_stack_map.bpf.o`: the kernel loads the
/// program.
const _: () = {
    static MAP_IN: BpfMap = BpfMap::new(BPF_MAP_TYPE_STACK, 0, 4, 32, 0);
    static MAP_OUT: BpfMap = BpfMap::new(BPF_MAP_TYPE_STACK, 0, 4, 32, 0);

    #[inline(never)]
    fn _test(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        packet: &mut [u8],
    ) -> u64 {
        let map_in = &raw const MAP_IN;
        let map_out = &raw const MAP_OUT;
        let range = packet.as_mut_ptr_range();
        let data = range.start;
        let data_end = range.end;
        if data.wrapping_add(14) > data_end {
            return 2;
        }
        let iph = data.wrapping_add(14);
        if iph.wrapping_add(20) > data_end {
            return 2;
        }
        let mut value: u32 = 0;
        let err = bpf_map_pop_elem(map_in, ptr::from_mut(&mut value).cast())
            .cast_signed();
        if err != 0 {
            return 2;
        }
        store32(iph, 16, u64::from(value));
        let err =
            bpf_map_push_elem(map_out, iph.wrapping_add(12), 0).cast_signed();
        if err != 0 {
            return 2;
        }
        0
    }

    pending!(_test => [LinuxSafe, XDP]);
};

/// `progs/test_map_ops.c:38` to `:122`, `map_update`, `map_delete`,
/// `map_push`, `map_pop`, `map_peek`, `map_for_each_pass` and
/// `map_for_each_fail`: each tracepoint program returns 0 where the frozen
/// `pid` differs from the upper half of `bpf_get_current_pid_tgid()`, and
/// stores into the global `long err` the answer of
/// `bpf_map_update_elem(&hash_map, &key, &val, BPF_NOEXIST)` (2), of
/// `bpf_map_delete_elem(&hash_map, &key)`, of
/// `bpf_map_push_elem(&stack_map, &val, 0)`, of
/// `bpf_map_pop_elem(&stack_map, &val)` and `bpf_map_peek_elem(&stack_map,
/// &val)` into an unwritten frame `int`, and, past
/// `bpf_map_update_elem(&array_map, &key, &val, flags)`, of
/// `bpf_for_each_map_elem(&array_map, callback, &callback_ctx, flags)` with
/// `flags` 0 or `BPF_NOEXIST`, the frame keys and values `const int` 0 and
/// 1; `callback` returns 0 and leaves its fifth parameter `flags`, the `r5`
/// the kernel leaves unwritten, unread. `prog_tests/map_ops.c` states
/// `ASSERT_OK(err, "test_map_ops__load")`: the kernel loads the seven
/// programs.
const _: () = {
    static HASH_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 1, 0);
    static STACK_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_STACK, 0, 4, 1, 0);
    static ARRAY_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 4, 1, 0);

    #[inline(never)]
    extern "C" fn callback(
        _map: *const BpfMap,
        _key: *const u8,
        _val: *mut u8,
        _ctx: *mut u8,
    ) -> i64 {
        0
    }

    #[inline(never)]
    fn map_update(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        err: &mut i64,
        pid_tgid: u64,
    ) -> u64 {
        let hash_map = &raw const HASH_MAP;
        let key: i32 = 0;
        let val: i32 = 1;
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *err = bpf_map_update_elem(
            hash_map,
            ptr::from_ref(&key).cast(),
            ptr::from_ref(&val).cast(),
            1,
        )
        .cast_signed();
        0
    }

    #[inline(never)]
    fn map_delete(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        err: &mut i64,
        pid_tgid: u64,
    ) -> u64 {
        let hash_map = &raw const HASH_MAP;
        let key: i32 = 0;
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *err = bpf_map_delete_elem(hash_map, ptr::from_ref(&key).cast())
            .cast_signed();
        0
    }

    #[inline(never)]
    fn map_push(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        err: &mut i64,
        pid_tgid: u64,
    ) -> u64 {
        let stack_map = &raw const STACK_MAP;
        let val: i32 = 1;
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *err = bpf_map_push_elem(stack_map, ptr::from_ref(&val).cast(), 0)
            .cast_signed();
        0
    }

    #[inline(never)]
    fn map_pop(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        err: &mut i64,
        pid_tgid: u64,
    ) -> u64 {
        let stack_map = &raw const STACK_MAP;
        let mut val = MaybeUninit::<i32>::uninit();
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *err =
            bpf_map_pop_elem(stack_map, val.as_mut_ptr().cast()).cast_signed();
        0
    }

    #[inline(never)]
    fn map_peek(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        err: &mut i64,
        pid_tgid: u64,
    ) -> u64 {
        let stack_map = &raw const STACK_MAP;
        let mut val = MaybeUninit::<i32>::uninit();
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *err =
            bpf_map_peek_elem(stack_map, val.as_mut_ptr().cast()).cast_signed();
        0
    }

    #[inline(always)]
    fn for_each(
        array_map: &'static BpfMap,
        pid: &i32,
        err: &mut i64,
        pid_tgid: u64,
        flags: u64,
    ) {
        let key: i32 = 0;
        let val: i32 = 1;
        let mut callback_ctx = MaybeUninit::<i32>::uninit();
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return;
        }
        bpf_map_update_elem(
            array_map,
            ptr::from_ref(&key).cast(),
            ptr::from_ref(&val).cast(),
            flags,
        );
        *err = bpf_for_each_map_elem(
            array_map,
            callback,
            callback_ctx.as_mut_ptr().cast(),
            flags,
        )
        .cast_signed();
    }

    #[inline(never)]
    fn map_for_each_pass(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        err: &mut i64,
        pid_tgid: u64,
    ) -> u64 {
        let array_map = &ARRAY_MAP;
        for_each(array_map, pid, err, pid_tgid, 0);
        0
    }

    #[inline(never)]
    fn map_for_each_fail(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        pid: &i32,
        err: &mut i64,
        pid_tgid: u64,
    ) -> u64 {
        let array_map = &ARRAY_MAP;
        for_each(array_map, pid, err, pid_tgid, 1);
        0
    }

    holds!(
        map_update,
        map_delete,
        map_push,
        map_pop,
        map_peek,
        => [LinuxSafe, XDP]
    );
    pending!(map_for_each_pass, map_for_each_fail => [LinuxSafe, XDP]);
};

/// `progs/test_pe_preserve_elems.c:23` and `:31`, `read_array_1` and
/// `read_array_2`: each `raw_tp` program returns the answer of
/// `bpf_perf_event_read_value` on the index 0 of its perf event array
/// (`array_1`, `array_2` with `BPF_F_PRESERVE_ELEMS`) into the 24-byte frame
/// `struct bpf_perf_event_value` it leaves unwritten, of `sizeof(val)` (24)
/// bytes. `prog_tests/pe_preserve_elems.c` states `CHECK(!skel,
/// "skel_open", "failed to open skeleton\n")` on
/// `test_pe_preserve_elems__open_and_load`: the kernel loads the two
/// programs.
const _: () = {
    static ARRAY_1: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_PERF_EVENT_ARRAY, 4, 4, 1, 0);
    static ARRAY_2: BpfMap = BpfMap::new(
        BPF_MAP_TYPE_PERF_EVENT_ARRAY,
        4,
        4,
        1,
        BPF_F_PRESERVE_ELEMS,
    );

    #[inline(never)]
    fn read_array_1(
        _context: &BpfRawTracepointArgs<4, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let array_1 = &raw const ARRAY_1;
        let mut val = MaybeUninit::<[u8; 24]>::uninit();
        bpf_perf_event_read_value(array_1, 0, val.as_mut_ptr().cast(), 24)
            .cast_signed()
            .cast_unsigned()
    }

    #[inline(never)]
    fn read_array_2(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let array_2 = &raw const ARRAY_2;
        let mut val = MaybeUninit::<[u8; 24]>::uninit();
        bpf_perf_event_read_value(array_2, 0, val.as_mut_ptr().cast(), 24)
            .cast_signed()
            .cast_unsigned()
    }

    holds!(read_array_1, read_array_2 => [LinuxSafe, XDP]);
};

/// `progs/test_btf_newkv.c:41`, `_dummy_tracepoint`, with the `noinline`
/// global functions `test_long_fname_1` and `test_long_fname_2`: the
/// program returns `test_long_fname_1()`, which returns
/// `test_long_fname_2()`, which looks up the key 0 of the array `btf_map`
/// (`struct ipv_counts`: `v4` 0, `v6` 4, the BTF of the key and the value
/// in the map definition), returns 0 at a null answer and adds 1 to
/// `counts->v6`, returning 0. `prog_tests/btf.c` sets the type
/// `BPF_PROG_TYPE_TRACEPOINT` and states `CHECK(err < 0,
/// "bpf_object__load: %d", err)`: the kernel loads the program.
const _: () = {
    static BTF_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 4, 0);

    #[inline(never)]
    fn test_long_fname_2() -> i32 {
        global();
        let btf_map = &raw const BTF_MAP;
        let key: i32 = 0;
        let counts = bpf_map_lookup_elem(btf_map, ptr::from_ref(&key).cast());
        if counts.is_null() {
            return 0;
        }
        store32(counts, 4, load32(counts, 4).wrapping_add(1));
        0
    }

    #[inline(never)]
    fn test_long_fname_1() -> i32 {
        global();
        test_long_fname_2()
    }

    #[inline(never)]
    fn _dummy_tracepoint(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        i64::from(test_long_fname_1()).cast_unsigned()
    }

    holds!(_dummy_tracepoint => [LinuxSafe, XDP]);
};

/// `progs/test_btf_nokv.c:40`, `_dummy_tracepoint`, with the global
/// functions `test_long_fname_1` and `test_long_fname_2`: the program of
/// the block above on a `btf_map` whose definition names `key_size` and
/// `value_size` alone. `prog_tests/btf.c` states `CHECK(err < 0,
/// "bpf_object__load: %d", err)` with `btf_kv_notfound`: the kernel loads
/// the program.
const _: () = {
    static BTF_MAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 4, 0);

    #[inline(never)]
    fn test_long_fname_2() -> i32 {
        global();
        let btf_map = &raw const BTF_MAP;
        let key: i32 = 0;
        let counts = bpf_map_lookup_elem(btf_map, ptr::from_ref(&key).cast());
        if counts.is_null() {
            return 0;
        }
        store32(counts, 4, load32(counts, 4).wrapping_add(1));
        0
    }

    #[inline(never)]
    fn test_long_fname_1() -> i32 {
        global();
        test_long_fname_2()
    }

    #[inline(never)]
    fn _dummy_tracepoint(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
    ) -> u64 {
        i64::from(test_long_fname_1()).cast_unsigned()
    }

    holds!(_dummy_tracepoint => [LinuxSafe, XDP]);
};

/// `progs/test_obj_id.c:17`, `test_obj_id`: the `raw_tp/sys_enter` program
/// looks up the key 0 of the one-entry array `test_map_id` (`__u64` values),
/// keeps the answer (`__sink`) and returns 0. `prog_tests/bpf_obj_id.c`
/// states `ASSERT_OK(err, "bpf_prog_test_load")` on each load of
/// `test_obj_id.bpf.o`: the kernel loads the program.
const _: () = {
    static TEST_MAP_ID: BpfMap = BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1, 0);

    #[inline(never)]
    fn test_obj_id(
        _context: &BpfRawTracepointArgs<2, BPF_PROG_TYPE_RAW_TRACEPOINT>,
    ) -> u64 {
        let test_map_id = &raw const TEST_MAP_ID;
        let key: u32 = 0;
        let _value =
            bpf_map_lookup_elem(test_map_id, ptr::from_ref(&key).cast());
        0
    }

    holds!(test_obj_id => [LinuxSafe, XDP]);
};

/// `progs/rhash.c:10` to `:360`, the `BPF_MAP_TYPE_RHASH` maps `rhmap` (128
/// entries of `struct elem`, 132 bytes: `arr` at 0, `val` at 128) and
/// `special_fields` (1 entry of `struct special_elem`, 16 bytes: the task
/// kptr `task` at 0, `val` at 8), with `int` keys and the `.bss` global
/// `err`. `test_rhash_lookup_update` (key 5) checks the key absent, writes
/// it with `BPF_NOEXIST` and `val` 3 and reads it back;
/// `test_rhash_update_delete` (key 6) writes and deletes it and checks it
/// absent; `test_rhash_update_elements` writes the keys 0 to 127 with `val`
/// equal to the key and reads each back, then deletes each and checks it
/// absent; `test_rhash_update_exist` (key 10) checks `BPF_EXIST` answering
/// `-ENOENT` (2), writes `val` 100, rewrites `val` 200 with `BPF_EXIST` and
/// reads both back; `test_rhash_update_any` (key 11) writes 111 and 222
/// with `BPF_ANY`; `test_rhash_noexist_duplicate` (key 12) checks a second
/// `BPF_NOEXIST` answering `-EEXIST` (17); `test_rhash_delete_nonexistent`
/// checks the delete of the key 99999 answering `-ENOENT`. Each returns
/// the step that fails and stores it into `err`. `test_rhash_kptr_update`
/// and `test_rhash_kptr_delete` write the key 0 of `special_fields`,
/// exchange an acquired current task into the `task` kptr of its value,
/// and then rewrite the value with `BPF_EXIST` and `val` 2, or delete the
/// key, before exchanging the kptr out and releasing it.
/// `prog_tests/rhash.c` states `ASSERT_OK(err, "skel_load")` on
/// `rhash__load` for each program it runs: the kernel loads the nine
/// programs.
const _: () = {
    /// `struct special_elem` (`progs/rhash.c`, 16 bytes): `task` 0, `val` 8.
    #[repr(C)]
    struct SpecialElem {
        task: Kptr<kernel::TaskStruct>,
        val: i32,
    }

    static RHMAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_RHASH, 4, 132, 128, BPF_F_NO_PREALLOC);
    static SPECIAL_FIELDS: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_RHASH, 4, 16, 1, BPF_F_NO_PREALLOC)
            .value::<SpecialElem>();

    #[inline(always)]
    fn set(err: &mut i32, answer: i64) {
        *err = low32(answer.cast_unsigned()).cast_signed();
    }

    #[inline(never)]
    fn test_rhash_lookup_update(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        err: &mut i32,
    ) -> u64 {
        sleepable();
        let rhmap = &raw const RHMAP;
        let key: i32 = 5;
        let mut empty = [0_u32; 33];
        empty[32] = 3;
        *err = 1;
        let e = bpf_map_lookup_elem(rhmap, (&raw const key).cast());
        if !e.is_null() {
            return 1;
        }
        set(
            err,
            bpf_map_update_elem(
                rhmap,
                (&raw const key).cast(),
                empty.as_ptr().cast(),
                1,
            )
            .cast_signed(),
        );
        if *err != 0 {
            return 1;
        }
        let e = bpf_map_lookup_elem(rhmap, (&raw const key).cast());
        if e.is_null() || low32(load32(e, 128)) != empty[32] {
            *err = 2;
            return 2;
        }
        *err = 0;
        0
    }

    #[inline(never)]
    fn test_rhash_update_delete(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        err: &mut i32,
    ) -> u64 {
        sleepable();
        let rhmap = &raw const RHMAP;
        let key: i32 = 6;
        let mut empty = [0_u32; 33];
        empty[32] = 4;
        *err = 1;
        let e = bpf_map_lookup_elem(rhmap, (&raw const key).cast());
        if !e.is_null() {
            return 1;
        }
        set(
            err,
            bpf_map_update_elem(
                rhmap,
                (&raw const key).cast(),
                empty.as_ptr().cast(),
                1,
            )
            .cast_signed(),
        );
        if *err != 0 {
            return 2;
        }
        set(
            err,
            bpf_map_delete_elem(rhmap, (&raw const key).cast()).cast_signed(),
        );
        if *err != 0 {
            return 3;
        }
        let e = bpf_map_lookup_elem(rhmap, (&raw const key).cast());
        if !e.is_null() {
            *err = 4;
            return 4;
        }
        *err = 0;
        0
    }

    #[inline(never)]
    fn test_rhash_update_elements(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        err: &mut i32,
    ) -> u64 {
        sleepable();
        let rhmap = &raw const RHMAP;
        let mut key: i32;
        let mut empty = [0_u32; 33];
        empty[32] = 4;
        *err = 1;
        let mut i: i32 = 0;
        while i < 128 {
            key = i;
            let e = bpf_map_lookup_elem(rhmap, (&raw const key).cast());
            if !e.is_null() {
                return 1;
            }
            empty[32] = key.cast_unsigned();
            set(
                err,
                bpf_map_update_elem(
                    rhmap,
                    (&raw const key).cast(),
                    empty.as_ptr().cast(),
                    1,
                )
                .cast_signed(),
            );
            if *err != 0 {
                return 2;
            }
            let e = bpf_map_lookup_elem(rhmap, (&raw const key).cast());
            if e.is_null() || low32(load32(e, 128)).cast_signed() != key {
                *err = 4;
                return 4;
            }
            i += 1;
        }
        i = 0;
        while i < 128 {
            key = i;
            set(
                err,
                bpf_map_delete_elem(rhmap, (&raw const key).cast())
                    .cast_signed(),
            );
            if *err != 0 {
                return 3;
            }
            let e = bpf_map_lookup_elem(rhmap, (&raw const key).cast());
            if !e.is_null() {
                *err = 5;
                return 5;
            }
            i += 1;
        }
        *err = 0;
        0
    }

    #[inline(never)]
    fn test_rhash_update_exist(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        err: &mut i32,
    ) -> u64 {
        sleepable();
        let rhmap = &raw const RHMAP;
        let key: i32 = 10;
        let mut val1 = [0_u32; 33];
        let mut val2 = [0_u32; 33];
        val1[32] = 100;
        val2[32] = 200;
        *err = 1;
        let ret = bpf_map_update_elem(
            rhmap,
            (&raw const key).cast(),
            val1.as_ptr().cast(),
            2,
        )
        .cast_signed();
        if ret != -2 {
            return 1;
        }
        let ret = bpf_map_update_elem(
            rhmap,
            (&raw const key).cast(),
            val1.as_ptr().cast(),
            1,
        )
        .cast_signed();
        if ret != 0 {
            return 2;
        }
        let e = bpf_map_lookup_elem(rhmap, (&raw const key).cast());
        if e.is_null() || load32(e, 128) != 100 {
            return 3;
        }
        let ret = bpf_map_update_elem(
            rhmap,
            (&raw const key).cast(),
            val2.as_ptr().cast(),
            2,
        )
        .cast_signed();
        if ret != 0 {
            return 4;
        }
        let e = bpf_map_lookup_elem(rhmap, (&raw const key).cast());
        if e.is_null() || load32(e, 128) != 200 {
            return 5;
        }
        bpf_map_delete_elem(rhmap, (&raw const key).cast());
        *err = 0;
        0
    }

    #[inline(never)]
    fn test_rhash_update_any(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        err: &mut i32,
    ) -> u64 {
        sleepable();
        let rhmap = &raw const RHMAP;
        let key: i32 = 11;
        let mut val1 = [0_u32; 33];
        let mut val2 = [0_u32; 33];
        val1[32] = 111;
        val2[32] = 222;
        *err = 1;
        let ret = bpf_map_update_elem(
            rhmap,
            (&raw const key).cast(),
            val1.as_ptr().cast(),
            0,
        )
        .cast_signed();
        if ret != 0 {
            return 1;
        }
        let e = bpf_map_lookup_elem(rhmap, (&raw const key).cast());
        if e.is_null() || load32(e, 128) != 111 {
            return 2;
        }
        let ret = bpf_map_update_elem(
            rhmap,
            (&raw const key).cast(),
            val2.as_ptr().cast(),
            0,
        )
        .cast_signed();
        if ret != 0 {
            return 3;
        }
        let e = bpf_map_lookup_elem(rhmap, (&raw const key).cast());
        if e.is_null() || load32(e, 128) != 222 {
            return 4;
        }
        bpf_map_delete_elem(rhmap, (&raw const key).cast());
        *err = 0;
        0
    }

    #[inline(never)]
    fn test_rhash_noexist_duplicate(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        err: &mut i32,
    ) -> u64 {
        sleepable();
        let rhmap = &raw const RHMAP;
        let key: i32 = 12;
        let mut val = [0_u32; 33];
        val[32] = 600;
        *err = 1;
        let ret = bpf_map_update_elem(
            rhmap,
            (&raw const key).cast(),
            val.as_ptr().cast(),
            1,
        )
        .cast_signed();
        if ret != 0 {
            return 1;
        }
        let ret = bpf_map_update_elem(
            rhmap,
            (&raw const key).cast(),
            val.as_ptr().cast(),
            1,
        )
        .cast_signed();
        if ret != -17 {
            return 2;
        }
        bpf_map_delete_elem(rhmap, (&raw const key).cast());
        *err = 0;
        0
    }

    #[inline(never)]
    fn test_rhash_delete_nonexistent(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        err: &mut i32,
    ) -> u64 {
        sleepable();
        let rhmap = &raw const RHMAP;
        let key: i32 = 99999;
        *err = 1;
        let ret =
            bpf_map_delete_elem(rhmap, (&raw const key).cast()).cast_signed();
        if ret != -2 {
            return 1;
        }
        *err = 0;
        0
    }

    #[inline(never)]
    fn test_rhash_kptr_update(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        err: &mut i32,
    ) -> u64 {
        sleepable();
        let special_fields = &raw const SPECIAL_FIELDS;
        let mut val1 = [0_u64; 2];
        let mut val2 = [0_u64; 2];
        val1[1] = 1;
        val2[1] = 2;
        let key: i32 = 0;
        *err = 1;
        if bpf_map_update_elem(
            special_fields,
            (&raw const key).cast(),
            val1.as_ptr().cast(),
            1,
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        *err = 2;
        let elem = bpf_map_lookup_elem(special_fields, (&raw const key).cast());
        if elem.is_null() {
            return 2;
        }
        *err = 3;
        let Some(task) = bpf_task_acquire(bpf_get_current_task_btf()) else {
            return 3;
        };
        *err = 4;
        let old = bpf_kptr_xchg(member!(elem, SpecialElem, task), Some(task));
        if let Some(old) = old {
            bpf_task_release(old);
            return 4;
        }
        *err = 5;
        if bpf_map_update_elem(
            special_fields,
            (&raw const key).cast(),
            val2.as_ptr().cast(),
            2,
        )
        .cast_signed()
            != 0
        {
            return 5;
        }
        *err = 6;
        let elem = bpf_map_lookup_elem(special_fields, (&raw const key).cast());
        if elem.is_null() || load32(elem, 8) != 2 {
            return 6;
        }
        *err = 7;
        let Some(old) = bpf_kptr_xchg(member!(elem, SpecialElem, task), None)
        else {
            return 7;
        };
        bpf_task_release(old);
        *err = 8;
        if bpf_map_delete_elem(special_fields, (&raw const key).cast())
            .cast_signed()
            != 0
        {
            return 8;
        }
        *err = 0;
        0
    }

    #[inline(never)]
    fn test_rhash_kptr_delete(
        _context: &Syscall<BPF_PROG_TYPE_SYSCALL>,
        err: &mut i32,
    ) -> u64 {
        sleepable();
        let special_fields = &raw const SPECIAL_FIELDS;
        let val = [0_u64; 2];
        let key: i32 = 0;
        *err = 1;
        if bpf_map_update_elem(
            special_fields,
            (&raw const key).cast(),
            val.as_ptr().cast(),
            1,
        )
        .cast_signed()
            != 0
        {
            return 1;
        }
        *err = 2;
        let elem = bpf_map_lookup_elem(special_fields, (&raw const key).cast());
        if elem.is_null() {
            return 2;
        }
        *err = 3;
        let Some(task) = bpf_task_acquire(bpf_get_current_task_btf()) else {
            return 3;
        };
        *err = 4;
        let old = bpf_kptr_xchg(member!(elem, SpecialElem, task), Some(task));
        if let Some(old) = old {
            bpf_task_release(old);
            return 4;
        }
        *err = 5;
        if bpf_map_delete_elem(special_fields, (&raw const key).cast())
            .cast_signed()
            != 0
        {
            return 5;
        }
        *err = 6;
        let Some(old) = bpf_kptr_xchg(member!(elem, SpecialElem, task), None)
        else {
            return 6;
        };
        bpf_task_release(old);
        *err = 0;
        0
    }

    holds!(
        test_rhash_lookup_update,
        test_rhash_update_delete,
        test_rhash_update_exist,
        test_rhash_update_any,
        test_rhash_noexist_duplicate,
        test_rhash_delete_nonexistent,
        => [LinuxSafe, XDP]
    );
    pending!(
        test_rhash_update_elements,
        test_rhash_kptr_update,
        test_rhash_kptr_delete,
        => [LinuxSafe, XDP]
    );
};

/// `progs/metadata_unused.c:7` to `:15` and `progs/metadata_used.c:7` to
/// `:15`, the `cgroup_skb/egress` program `prog` of each object beside the
/// `.rodata` globals `bpf_metadata_a` (`"foo"`, `"bar"`) and
/// `bpf_metadata_b` (1, 2): the first returns 0, the second returns
/// `bpf_metadata_b ? 1 : 0`, the frozen value 2 giving 1.
/// `prog_tests/metadata.c` states `CHECK(!obj, "skel-load", ...)` on
/// `metadata_unused__open_and_load` and `metadata_used__open_and_load`: the
/// kernel loads both programs, each exit inside `[0, 3]`.
const _: () = {
    #[inline(never)]
    fn prog(
        _ctx: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
    ) -> u64 {
        bounded(0, 0, 3)
    }

    holds!(prog => [LinuxSafe, XDP]);
};

/// `progs/metadata_used.c`, the program of the block above with
/// `bpf_metadata_b` frozen at 2.
const _: () = {
    const BPF_METADATA_B: i32 = 2;

    #[inline(never)]
    fn prog(
        _ctx: &SkBuff<BPF_PROG_TYPE_CGROUP_SKB, BPF_CGROUP_INET_EGRESS>,
    ) -> u64 {
        bounded(u64::from(BPF_METADATA_B != 0), 0, 3)
    }

    holds!(prog => [LinuxSafe, XDP]);
};

/// `progs/bpf_hashmap_lookup.c:9` to `:63`, the hash map `hash_map_bench`
/// at the default settings of `benchs/bench_bpf_hashmap_lookup.c` (4-byte
/// keys, 8-byte values, 1000 entries) and the `.bss` globals `nr_entries`,
/// `nr_loops`, `key` (`u32[NR_CPUS]`, 256), `percpu_times_index` (`u64[256]`)
/// and `percpu_times` (`u64[256][NR_SLOTS]`, 32 slots): `benchmark`
/// (`fentry/` `sys_getpgid`) takes the slot `percpu_times_index[cpu &
/// CPU_MASK] % NR_SLOTS`, runs `bpf_loop(nr_loops, loop_lookup_callback)`,
/// whose callback runs `bpf_loop(nr_entries, lookup_callback)`, which
/// writes `index + 1` into `key[0]` (`patch_key`) and looks the key up,
/// returning 1 at a null answer; it stores the time into the slot and
/// counts the slot index up. `benchs/bench_bpf_hashmap_lookup.c` states
/// `fprintf(stderr, "failed to load map: %s", ...)` and `exit(1)` past a
/// failing `bpf_hashmap_lookup__load`: the kernel loads the program.
const _: () = {
    static HASH_MAP_BENCH: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 0, 0, 0, 0);
    static mut NR_ENTRIES: u64 = 0;
    static mut KEY: [u32; 256] = [0; 256];

    #[inline(always)]
    fn patch_key(i: u32) {
        // SAFETY: the callbacks alone write the key array.
        unsafe { (&raw mut KEY).cast::<u32>().write(i.wrapping_add(1)) };
    }

    #[inline(never)]
    extern "C" fn lookup_callback(index: u64, _unused: *mut u8) -> i64 {
        patch_key(low32(index));
        let found = bpf_map_lookup_elem(
            &raw const HASH_MAP_BENCH,
            (&raw const KEY).cast(),
        );
        i64::from(found.is_null())
    }

    #[inline(never)]
    extern "C" fn loop_lookup_callback(_index: u64, _unused: *mut u8) -> i64 {
        // SAFETY: the loader alone writes `nr_entries`, before the load.
        let nr_entries = unsafe { *(&raw const NR_ENTRIES) };
        i64::from(
            bpf_loop(
                u64::from(low32(nr_entries)),
                lookup_callback,
                ptr::null_mut(),
                0,
            )
            .cast_signed()
                == 0,
        )
    }

    #[inline(never)]
    fn benchmark(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        nr_loops: &u64,
        percpu_times_index: &mut [u64; 256],
        percpu_times: &mut [[u64; 32]; 256],
        start_time: u64,
        end_time: u64,
    ) -> u64 {
        let cpu = low32(bpf_get_smp_processor_id());
        let slot = offset(u64::from(cpu & 255));
        let times_index = low32(mod64(percpu_times_index[slot], 32));
        bpf_loop(
            u64::from(low32(*nr_loops)),
            loop_lookup_callback,
            ptr::null_mut(),
            0,
        );
        percpu_times[slot][offset(u64::from(times_index))] =
            end_time.wrapping_sub(start_time);
        percpu_times_index[slot] = percpu_times_index[slot].wrapping_add(1);
        0
    }

    pending!(benchmark => [LinuxSafe, XDP]);
};

/// `progs/bpf_hashmap_full_update_bench.c:9` to `:40`, the hash map
/// `hash_map_bench` (`MAX_ENTRIES` 1000, `u32` keys, `u64` values):
/// `benchmark` (`fentry/` `sys_getpgid`) takes the key `cpu + MAX_ENTRIES`
/// of its frame, runs `bpf_loop(nr_loops, loop_update_callback, &key)`,
/// whose callback writes the value 1 at the key with `BPF_ANY`, and stores
/// the time into `percpu_time[cpu & 255]`.
/// `benchs/bench_bpf_hashmap_full_update.c` states `fprintf(stderr, "failed
/// to load skeleton\n")` and `exit(1)` past a failing
/// `bpf_hashmap_full_update_bench__load`: the kernel loads the program.
const _: () = {
    static HASH_MAP_BENCH: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 8, 1000, 0);

    #[inline(never)]
    extern "C" fn loop_update_callback(_index: u64, key: *mut u8) -> i64 {
        let init_val: u64 = 1;
        bpf_map_update_elem(
            &raw const HASH_MAP_BENCH,
            key,
            (&raw const init_val).cast(),
            0,
        );
        0
    }

    #[inline(never)]
    fn benchmark(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        nr_loops: &u64,
        percpu_time: &mut [u64; 256],
        start_time: u64,
        end_time: u64,
    ) -> u64 {
        let cpu = low32(bpf_get_smp_processor_id());
        let mut key = cpu.wrapping_add(1000);
        bpf_loop(
            u64::from(low32(*nr_loops)),
            loop_update_callback,
            (&raw mut key).cast(),
            0,
        );
        percpu_time[offset(u64::from(cpu & 255))] =
            end_time.wrapping_sub(start_time);
        0
    }

    pending!(benchmark => [LinuxSafe, XDP]);
};

/// `progs/bloom_filter_bench.c:11` to `:154` at the default settings of
/// `benchs/bench_bloom_filter_map.c` (1000 entries, 8-byte values, the
/// value as the key of `hashmap`, 3 hash functions): `array_map`,
/// `bloom_map` and `hashmap`, the `.bss` globals `rand_vals` (2500000
/// bytes), `percpu_stats` (256 entries of 256 bytes, `stats[3]` at 0),
/// `value_size` and `error`, and the `.rodata` settings `hashmap_use_bloom`
/// and `count_false_hits`. `bloom_lookup` and `bloom_update` walk
/// `array_map` with `bloom_callback`, which peeks or pushes each value into
/// the map of `struct callback_ctx` (`map` at 0, `update` at 8), sets bit 1
/// of `error` and returns 1 at a nonzero answer, and counts `hit_key` (0)
/// into `percpu_stats[cpu & 255]`. `bloom_hashmap_lookup` walks 1024
/// indexes from `bpf_get_prandom_u32()`, each masked with `(1ULL << 21) -
/// 1` and stepped by `value_size`, peeking `bloom_map` at `rand_vals +
/// index` where `hashmap_use_bloom` holds (an answer other than `-ENOENT`
/// sets bit 2 of `error` and returns 0, `-ENOENT` counts a hit and
/// continues) and looking `hashmap` up at the same bytes, counting a hit,
/// or a `false_hit_key` (2) and a `drop_key` (1). The block spells the
/// three programs once per setting. `benchs/bench_bloom_filter_map.c`
/// states `fprintf(stderr, "failed to load skeleton\n")` and `exit(1)` past
/// a failing `bloom_filter_bench__load`: the kernel loads the three
/// programs under each setting.
#[rustc_macro_transparency = "semiopaque"]
macro bloom_filter_bench($use_bloom:literal, $false_hits:literal) {
    const _: () = {
        const HASHMAP_USE_BLOOM: bool = $use_bloom;
        const COUNT_FALSE_HITS: bool = $false_hits;

        static ARRAY_MAP: BpfMap =
            BpfMap::new(BPF_MAP_TYPE_ARRAY, 4, 8, 1000, 0);
        static BLOOM_MAP: BpfMap =
            BpfMap::new(BPF_MAP_TYPE_BLOOM_FILTER, 0, 8, 1000, 0).extra(3);
        static HASHMAP: BpfMap = BpfMap::new(BPF_MAP_TYPE_HASH, 8, 8, 1000, 0);

        #[repr(C)]
        struct CallbackCtx {
            map: *const BpfMap,
            update: bool,
        }

        static mut PERCPU_STATS: [[u32; 64]; 256] = [[0; 64]; 256];
        static mut ERROR: i32 = 0;

        #[inline(always)]
        fn log_result(key: u32) {
            let cpu = low32(bpf_get_smp_processor_id());
            let slot = offset(u64::from(cpu & 255));
            // SAFETY: the programs and the callback of the block alone write
            // the statistics.
            unsafe {
                let stat = &raw mut PERCPU_STATS[slot][offset(u64::from(key))];
                stat.write(stat.read().wrapping_add(1));
            }
        }

        #[inline(never)]
        extern "C" fn bloom_callback(
            _map: *const BpfMap,
            _key: *const u8,
            val: *mut u8,
            data: *mut u8,
        ) -> i64 {
            // SAFETY: `data` names the `struct callback_ctx` of the frame of
            // the program that hands it to `bpf_for_each_map_elem`.
            let data = unsafe { &*data.cast::<CallbackCtx>() };
            let err = if data.update {
                bpf_map_push_elem(data.map, val, 0).cast_signed()
            } else {
                bpf_map_peek_elem(data.map, val).cast_signed()
            };
            if err != 0 {
                // SAFETY: the programs and the callback of the block alone
                // write the global.
                unsafe { *(&raw mut ERROR) |= 1 };
                return 1;
            }
            log_result(0);
            0
        }

        #[inline(never)]
        fn bloom_lookup(
            _context: &BpfRawTracepointArgs<
                1,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY,
            >,
        ) -> u64 {
            let mut data = CallbackCtx {
                map: &raw const BLOOM_MAP,
                update: false,
            };
            bpf_for_each_map_elem(
                &raw const ARRAY_MAP,
                bloom_callback,
                (&raw mut data).cast(),
                0,
            );
            0
        }

        #[inline(never)]
        fn bloom_update(
            _context: &BpfRawTracepointArgs<
                1,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY,
            >,
        ) -> u64 {
            let mut data = CallbackCtx {
                map: &raw const BLOOM_MAP,
                update: true,
            };
            bpf_for_each_map_elem(
                &raw const ARRAY_MAP,
                bloom_callback,
                (&raw mut data).cast(),
                0,
            );
            0
        }

        #[inline(never)]
        fn bloom_hashmap_lookup(
            _context: &BpfRawTracepointArgs<
                1,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY,
            >,
            rand_vals: &mut [u8; 2500000],
            value_size: &u8,
            prandom: u32,
        ) -> u64 {
            let mut index = prandom;
            let bitmask: u32 = low32((1 << 21) - 1);
            let mut i: i32 = 0;
            while i < 1024 {
                index &= bitmask;
                let key = rand_vals
                    .as_mut_ptr()
                    .wrapping_add(offset(u64::from(index)));
                let mut hit = false;
                if HASHMAP_USE_BLOOM {
                    let err = bpf_map_peek_elem(&raw const BLOOM_MAP, key)
                        .cast_signed();
                    if err != 0 {
                        if err != -2 {
                            // SAFETY: the programs and the callback of the
                            // block alone write the global.
                            unsafe { *(&raw mut ERROR) |= 2 };
                            return 0;
                        }
                        log_result(0);
                        hit = true;
                    }
                }
                if !hit {
                    let result = bpf_map_lookup_elem(&raw const HASHMAP, key);
                    if !result.is_null() {
                        log_result(0);
                    } else {
                        if HASHMAP_USE_BLOOM && COUNT_FALSE_HITS {
                            log_result(2);
                        }
                        log_result(1);
                    }
                }
                i += 1;
                index = index.wrapping_add(u32::from(*value_size));
            }
            0
        }

        pending!(
            bloom_lookup,
            bloom_update,
            bloom_hashmap_lookup,
            => [LinuxSafe, XDP]
        );
    };
}

bloom_filter_bench!(false, false);
bloom_filter_bench!(true, false);
bloom_filter_bench!(true, true);

/// `progs/htab_mem_bench.c:9` to `:105`, the hash map `htab` (4-byte keys,
/// `BPF_F_NO_PREALLOC`, the 8-byte values of the default settings of
/// `benchs/bench_htab_mem.c`) with the `.bss` globals `zeroed_value` (4096
/// bytes), `nr_thread` and `op_cnt`, and `struct update_ctx` (`from` at 0,
/// `step` at 4) on the frame. The callbacks of `bpf_loop(OP_BATCH, ...)`
/// (64) write `zeroed_value` at the key `from` with flags 0
/// (`overwrite_htab`) or `BPF_NOEXIST` (`newwrite_htab`), or delete the key
/// (`del_htab`), and step `from` by `step`. `overwrite`,
/// `batch_add_batch_del`, `add_only` (`?tp/syscalls/sys_enter_getpgid`) and
/// `del_only` (`?tp/syscalls/sys_enter_getppid`) start `from` at the
/// processor number (halved for the last two) and `step` at `nr_thread`
/// (halved), run their batches and add 1 or 2 to `op_cnt`.
/// `benchs/bench_htab_mem.c` turns on the programs of each use case and
/// states `fprintf(stderr, "failed to load skeleton\n")` past a failing
/// `htab_mem_bench__load`: the kernel loads the four programs.
const _: () = {
    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    static HTAB: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_HASH, 4, 0, 0, BPF_F_NO_PREALLOC);
    static ZEROED_VALUE: [u8; 4096] = [0; 4096];

    #[inline(always)]
    fn step(ctx: *mut u8) {
        let from = low32(load32(ctx, 0));
        let step = low32(load32(ctx, 4));
        store32(ctx, 0, u64::from(from.wrapping_add(step)));
    }

    #[inline(always)]
    fn write_htab(_i: u32, ctx: *mut u8, flags: u64) -> i64 {
        bpf_map_update_elem(
            &raw const HTAB,
            ctx.cast_const(),
            ZEROED_VALUE.as_ptr(),
            flags,
        );
        step(ctx);
        0
    }

    #[inline(never)]
    extern "C" fn overwrite_htab(i: u64, ctx: *mut u8) -> i64 {
        write_htab(low32(i), ctx, 0)
    }

    #[inline(never)]
    extern "C" fn newwrite_htab(i: u64, ctx: *mut u8) -> i64 {
        write_htab(low32(i), ctx, 1)
    }

    #[inline(never)]
    extern "C" fn del_htab(_i: u64, ctx: *mut u8) -> i64 {
        bpf_map_delete_elem(&raw const HTAB, ctx.cast_const());
        step(ctx);
        0
    }

    #[inline(always)]
    fn add(op_cnt: &mut i64, value: i64) {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicI64::from_ptr(ptr::from_mut(op_cnt)) }
            .fetch_add(value, Relaxed);
    }

    #[inline(never)]
    fn overwrite(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        nr_thread: &u32,
        op_cnt: &mut i64,
    ) -> u64 {
        let mut update = [0_u32; 2];
        update[0] = low32(bpf_get_smp_processor_id());
        update[1] = *nr_thread;
        bpf_loop(64, overwrite_htab, update.as_mut_ptr().cast(), 0);
        add(op_cnt, 1);
        0
    }

    #[inline(never)]
    fn batch_add_batch_del(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        nr_thread: &u32,
        op_cnt: &mut i64,
    ) -> u64 {
        let mut update = [0_u32; 2];
        update[0] = low32(bpf_get_smp_processor_id());
        update[1] = *nr_thread;
        bpf_loop(64, overwrite_htab, update.as_mut_ptr().cast(), 0);
        update[0] = low32(bpf_get_smp_processor_id());
        bpf_loop(64, del_htab, update.as_mut_ptr().cast(), 0);
        add(op_cnt, 2);
        0
    }

    #[inline(never)]
    fn add_only(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        nr_thread: &u32,
        op_cnt: &mut i64,
    ) -> u64 {
        let mut update = [0_u32; 2];
        update[0] = div32(low32(bpf_get_smp_processor_id()), 2);
        update[1] = div32(*nr_thread, 2);
        bpf_loop(64, newwrite_htab, update.as_mut_ptr().cast(), 0);
        add(op_cnt, 1);
        0
    }

    #[inline(never)]
    fn del_only(
        _context: &TraceEntry<BPF_PROG_TYPE_TRACEPOINT>,
        nr_thread: &u32,
        op_cnt: &mut i64,
    ) -> u64 {
        let mut update = [0_u32; 2];
        update[0] = div32(low32(bpf_get_smp_processor_id()), 2);
        update[1] = div32(*nr_thread, 2);
        bpf_loop(64, del_htab, update.as_mut_ptr().cast(), 0);
        add(op_cnt, 1);
        0
    }

    pending!(
        overwrite,
        batch_add_batch_del,
        add_only,
        del_only,
        => [LinuxSafe, XDP]
    );
};

/// `progs/lpm_trie_bench.c:15` to `:230` with `progs/lpm_trie.h`, the LPM
/// trie `trie_map` (`struct trie_key`, 8 bytes: `prefixlen` at 0, `data` at
/// 4; `__u32` values; `MAX_ENTRIES` 100000000) and the `.bss` globals
/// `hits`, `duration_ns`, `nr_entries`, `prefixlen`, `random`, `op`,
/// `latency_free_start` and `cur_key`. `trie_free_entry`
/// (`fentry/bpf_map_free_deferred`) takes the map of the work item
/// (`container_of(work, struct bpf_map, work)`, `work` at 176 of `struct
/// bpf_map`), reads its `map_type` (at 56) through `BPF_CORE_READ` and
/// returns 0 unless it reads `BPF_MAP_TYPE_LPM_TRIE` (11), reads its `name`
/// (at 120, `BPF_OBJ_NAME_LEN` 16 bytes) through `BPF_CORE_READ_STR_INTO`
/// and returns 0 unless it matches
/// `"trie_free_map"`, and stores the time into `latency_free_start`;
/// `trie_free_exit` (`fexit/bpf_map_free_deferred`) adds the elapsed time
/// to `duration_ns` and 1 to `hits`. `run_bench` (`xdp`) runs
/// `bpf_loop(NR_LOOPS, ...)` (10000) with the callback `op` names (`noop`,
/// `baseline`, `lookup`, `insert`, `update`, `delete`, each building its
/// key through `generate_key`, which writes `prefixlen` and a `data` taken
/// modulo `nr_entries` from `bpf_get_prandom_u32()` or from `cur_key++`),
/// prints `"invalid benchmark operation\n"` and returns `-1` for any other
/// `op`, and adds the time and the loop count to `duration_ns` and `hits`
/// before returning `err` (`LPM_BENCH_SUCCESS` 0, `LPM_BENCH_REINIT_MAP` 1,
/// or the error a callback stores). `benchs/bench_lpm_trie_map.c` states
/// `exit(1)` past a failing `lpm_trie_bench__open_and_load`: the kernel
/// loads the three programs.
const _: () = {
    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    static TRIE_MAP: BpfMap =
        BpfMap::new(BPF_MAP_TYPE_LPM_TRIE, 8, 4, 100000000, BPF_F_NO_PREALLOC);
    static mut NR_ENTRIES: u32 = 0;
    static mut PREFIXLEN: u32 = 0;
    static mut RANDOM: bool = false;
    static mut CUR_KEY: u32 = 0;

    #[inline(always)]
    fn add(global: &mut i64, value: i64) {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicI64::from_ptr(ptr::from_mut(global)) }
            .fetch_add(value, Relaxed);
    }

    #[inline(never)]
    fn trie_free_entry(
        context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FENTRY,
        >,
        latency_free_start: &mut u64,
        ktime: u64,
    ) -> u64 {
        let work = kernel_pointer::<kernel::WorkStruct>(load64(
            ptr::from_ref(context).cast::<u8>(),
            0,
        ));
        let map = work
            .cast::<u8>()
            .wrapping_sub(field!(BpfMap, work))
            .cast::<kernel::BpfMap>();
        let mut map_type: u32 = 0;
        bpf_probe_read_kernel(
            (&raw mut map_type).cast(),
            4,
            field_of(map, field!(BpfMap, map_type)),
        );
        if map_type != 11 {
            return 0;
        }
        let mut name = [0_u8; 16];
        bpf_probe_read_kernel_str(
            name.as_mut_ptr(),
            16,
            field_of(map, field!(BpfMap, name)),
        );
        if bpf_strncmp(name.as_ptr(), 16, b"trie_free_map\0".as_ptr())
            .cast_signed()
            != 0
        {
            return 0;
        }
        *latency_free_start = ktime;
        0
    }

    #[inline(never)]
    fn trie_free_exit(
        _context: &BpfRawTracepointArgs<
            1,
            BPF_PROG_TYPE_TRACING,
            BPF_TRACE_FEXIT,
        >,
        latency_free_start: &mut u64,
        duration_ns: &mut i64,
        hits: &mut i64,
        ktime: u64,
    ) -> u64 {
        if *latency_free_start == 0 {
            return 0;
        }
        let val = ktime.wrapping_sub(*latency_free_start);
        *latency_free_start = 0;
        add(duration_ns, val.cast_signed());
        add(hits, 1);
        0
    }

    #[inline(always)]
    fn generate_key(key: &mut [u32; 2]) {
        // SAFETY: the callbacks alone write `cur_key`, and the loader writes
        // the other globals before the load.
        unsafe {
            key[0] = *(&raw const PREFIXLEN);
            if *(&raw const RANDOM) {
                key[1] = mod32(
                    low32(bpf_get_prandom_u32()),
                    *(&raw const NR_ENTRIES),
                );
            } else {
                let cur_key = *(&raw const CUR_KEY);
                *(&raw mut CUR_KEY) = cur_key.wrapping_add(1);
                key[1] = mod32(cur_key, *(&raw const NR_ENTRIES));
            }
        }
    }

    #[inline(always)]
    fn last_entry(key: &[u32; 2]) -> bool {
        // SAFETY: the loader writes `nr_entries` before the load.
        key[1] == unsafe { *(&raw const NR_ENTRIES) }.wrapping_sub(1)
    }

    #[inline(never)]
    extern "C" fn noop(_index: u64, _unused: *mut u8) -> i64 {
        0
    }

    #[inline(never)]
    extern "C" fn baseline(_index: u64, _unused: *mut u8) -> i64 {
        let mut key = [0_u32; 2];
        generate_key(&mut key);
        // SAFETY: `key` names the frame local of the callback.
        let _blackbox = unsafe { (&raw const key[1]).read_volatile() };
        0
    }

    #[inline(never)]
    extern "C" fn lookup(_index: u64, retval: *mut u8) -> i64 {
        let mut key = [0_u32; 2];
        generate_key(&mut key);
        if bpf_map_lookup_elem(&raw const TRIE_MAP, key.as_ptr().cast())
            .is_null()
        {
            store32(retval, 0, u64::from((-2_i32).cast_unsigned()));
            return 1;
        }
        0
    }

    #[inline(never)]
    extern "C" fn insert(_index: u64, retval: *mut u8) -> i64 {
        let mut key = [0_u32; 2];
        let val: u32 = 1;
        generate_key(&mut key);
        let err = bpf_map_update_elem(
            &raw const TRIE_MAP,
            key.as_ptr().cast(),
            (&raw const val).cast(),
            1,
        )
        .cast_signed();
        if err != 0 {
            store32(retval, 0, u64::from(low32(err.cast_unsigned())));
            return 1;
        }
        if last_entry(&key) {
            store32(retval, 0, 1);
            return 1;
        }
        0
    }

    #[inline(never)]
    extern "C" fn update(_index: u64, retval: *mut u8) -> i64 {
        let mut key = [0_u32; 2];
        let val: u32 = 1;
        generate_key(&mut key);
        let err = bpf_map_update_elem(
            &raw const TRIE_MAP,
            key.as_ptr().cast(),
            (&raw const val).cast(),
            2,
        )
        .cast_signed();
        if err != 0 {
            store32(retval, 0, u64::from(low32(err.cast_unsigned())));
            return 1;
        }
        0
    }

    #[inline(never)]
    extern "C" fn delete(_index: u64, retval: *mut u8) -> i64 {
        let mut key = [0_u32; 2];
        generate_key(&mut key);
        let err = bpf_map_delete_elem(&raw const TRIE_MAP, key.as_ptr().cast())
            .cast_signed();
        if err != 0 {
            store32(retval, 0, u64::from(low32(err.cast_unsigned())));
            return 1;
        }
        if last_entry(&key) {
            store32(retval, 0, 1);
            return 1;
        }
        0
    }

    #[inline(never)]
    fn run_bench(
        _context: &XdpMd<BPF_PROG_TYPE_XDP, BPF_XDP>,
        op: &u8,
        duration_ns: &mut i64,
        hits: &mut i64,
        start: u64,
        end: u64,
    ) -> u64 {
        let mut err: i32 = 0;
        let err_ptr = (&raw mut err).cast::<u8>();
        let loops = match *op {
            0 => bpf_loop(10000, noop, ptr::null_mut(), 0).cast_signed(),
            1 => bpf_loop(10000, baseline, ptr::null_mut(), 0).cast_signed(),
            2 => bpf_loop(10000, lookup, err_ptr, 0).cast_signed(),
            3 => bpf_loop(10000, insert, err_ptr, 0).cast_signed(),
            4 => bpf_loop(10000, update, err_ptr, 0).cast_signed(),
            5 => bpf_loop(10000, delete, err_ptr, 0).cast_signed(),
            _ => {
                bpf_trace_printk(
                    b"invalid benchmark operation\n\0".as_ptr(),
                    29,
                );
                return (-1_i64).cast_unsigned();
            }
        };
        let loops = low32(loops.cast_unsigned()).cast_signed();
        let delta = end.wrapping_sub(start);
        add(duration_ns, delta.cast_signed());
        add(hits, i64::from(loops));
        i64::from(err).cast_unsigned()
    }

    holds!(trie_free_exit => [LinuxSafe, XDP]);
    pending!(trie_free_entry, run_bench => [LinuxSafe, XDP]);
};

/// `progs/local_storage_bench.c:9` to `:104`, the arrays of maps
/// `array_of_local_storage_maps` (task storage maps) and
/// `array_of_hash_maps` (hash maps of `HASHMAP_SZ` 4194304 entries), 1000
/// entries each, with the `.rodata` settings `use_hashmap`,
/// `hashmap_num_keys` (1000), `num_maps` (1000) and `interleave` of
/// `benchs/bench_local_storage.c`: `get_local` (`fentry/` `sys_getpgid`)
/// fills `struct loop_ctx` (the current task at 0, `loop_hits` at 8,
/// `loop_important_hits` at 16) on its frame and runs `bpf_loop(10000,
/// &loop, &lctx)`; `loop` runs `do_lookup` on `index % num_maps`, and again
/// on 0 for every third map where `interleave` holds; `do_lookup` looks the
/// inner map up, returns `-1` at a null answer, looks the key
/// `bpf_get_prandom_u32() % hashmap_num_keys` up in a hash map or gets the
/// task storage of the task with `BPF_LOCAL_STORAGE_GET_F_CREATE`, and
/// counts the hits. `get_local` adds both counts to `hits` and
/// `important_hits`. The block spells the program once per setting.
/// `benchs/bench_local_storage.c` states `fprintf(stderr, "Error loading
/// skeleton\n")` past a failing `local_storage_bench__load`: the kernel
/// loads the program under each setting.
#[rustc_macro_transparency = "semiopaque"]
macro local_storage_bench($use_hashmap:literal, $interleave:literal) {
    const _: () = {
        use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

        const USE_HASHMAP: u32 = $use_hashmap;
        const HASHMAP_NUM_KEYS: u32 = 1000;
        const NUM_MAPS: u32 = 1000;
        const INTERLEAVE: u32 = $interleave;

        static ARRAY_OF_LOCAL_STORAGE_MAPS: BpfMap =
            BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1000, 0)
                .inner(&ARRAY_OF_LOCAL_STORAGE_MAPS_INNER);
        static ARRAY_OF_LOCAL_STORAGE_MAPS_INNER: BpfMap =
            BpfMap::new(BPF_MAP_TYPE_TASK_STORAGE, 4, 4, 0, BPF_F_NO_PREALLOC);
        static ARRAY_OF_HASH_MAPS: BpfMap =
            BpfMap::new(BPF_MAP_TYPE_ARRAY_OF_MAPS, 4, 4, 1000, 0)
                .inner(&ARRAY_OF_HASH_MAPS_INNER);
        static ARRAY_OF_HASH_MAPS_INNER: BpfMap =
            BpfMap::new(BPF_MAP_TYPE_HASH, 4, 4, 4194304, 0);

        #[repr(C)]
        struct LoopCtx {
            task: &'static kernel::TaskStruct,
            loop_hits: i64,
            loop_important_hits: i64,
        }

        #[inline(always)]
        fn do_lookup(elem: u32, lctx: *mut LoopCtx) -> i32 {
            let map = if USE_HASHMAP != 0 {
                &raw const ARRAY_OF_HASH_MAPS
            } else {
                &raw const ARRAY_OF_LOCAL_STORAGE_MAPS
            };
            let mut idx: i32 = 0;
            let inner_map = bpf_map_lookup_elem(map, (&raw const elem).cast());
            if inner_map.is_null() {
                return -1;
            }
            // SAFETY: `lctx` names the `struct loop_ctx` of the frame of
            // `get_local`, which the loop hands to each step.
            unsafe {
                if USE_HASHMAP != 0 {
                    idx = mod32(low32(bpf_get_prandom_u32()), HASHMAP_NUM_KEYS)
                        .cast_signed();
                    bpf_map_lookup_elem(
                        inner_map.cast(),
                        (&raw const idx).cast(),
                    );
                } else {
                    bpf_task_storage_get(
                        inner_map.cast(),
                        (*lctx).task,
                        (&raw mut idx).cast(),
                        1,
                    );
                }
                (*lctx).loop_hits = (*lctx).loop_hits.wrapping_add(1);
                if elem == 0 {
                    (*lctx).loop_important_hits =
                        (*lctx).loop_important_hits.wrapping_add(1);
                }
            }
            0
        }

        #[inline(never)]
        extern "C" fn r#loop(index: u64, ctx: *mut u8) -> i64 {
            let lctx = ctx.cast::<LoopCtx>();
            let map_idx = mod32(low32(index), NUM_MAPS);
            do_lookup(map_idx, lctx);
            if INTERLEAVE != 0 && mod32(map_idx, 3) == 0 {
                do_lookup(0, lctx);
            }
            0
        }

        #[inline(never)]
        fn get_local(
            _context: &BpfRawTracepointArgs<
                1,
                BPF_PROG_TYPE_TRACING,
                BPF_TRACE_FENTRY,
            >,
            hits: &mut i64,
            important_hits: &mut i64,
        ) -> u64 {
            let mut lctx = LoopCtx {
                task: bpf_get_current_task_btf(),
                loop_hits: 0,
                loop_important_hits: 0,
            };
            bpf_loop(10000, r#loop, (&raw mut lctx).cast(), 0);
            // SAFETY: the atomics add to the 8 bytes of each global.
            unsafe {
                AtomicI64::from_ptr(ptr::from_mut(hits))
                    .fetch_add(lctx.loop_hits, Relaxed);
                AtomicI64::from_ptr(ptr::from_mut(important_hits))
                    .fetch_add(lctx.loop_important_hits, Relaxed);
            }
            0
        }

    pending!(get_local => [LinuxSafe, XDP]);
    };
}

local_storage_bench!(1, 0);
local_storage_bench!(0, 0);
local_storage_bench!(0, 1);

/// `test_lru_map.c:42` to `:92`, `bpf_map_lookup_elem_with_ref_bit`: the
/// `sched_cls` program the runner loads for each lookup it checks against an
/// LRU map (`BPF_MAP_TYPE_LRU_HASH` and `BPF_MAP_TYPE_LRU_PERCPU_HASH` from
/// `create_map`, 8-byte keys and values): `r9` the address of the 8-byte
/// value of a fresh one-entry array map (`BPF_LD_MAP_VALUE(BPF_REG_9, 0,
/// 0)`), the key the runner writes into the `ld_imm64` of `r3` (`key`, an
/// argument of the body) stored at `r10 - 8` and handed to
/// `bpf_map_lookup_elem`, and for a found entry its 8 bytes copied into the
/// array value and 42 returned (1 for none). The runner states
/// `assert(!bpf_map_lookup_elem_with_ref_bit(lru_map_fd, key, value))`, an
/// answer of 0 that the failed load (`pfd < 0`, -1) leaves out: the kernel
/// loads the program for both map types.
const _: () = {
    #[inline(never)]
    fn bpf_map_lookup_elem_with_ref_bit(
        _context: &SkBuff<BPF_PROG_TYPE_SCHED_CLS>,
        array_value: &mut [u8; 8],
        lru_value: Option<&[u8; 8]>,
        key: u64,
    ) -> u64 {
        let r9 = array_value.as_mut_ptr();
        let _key: u64 = key;
        let Some(value) = lru_value else {
            return 1;
        };
        store64(r9, 0, load64(value.as_ptr(), 0));
        42
    }

    holds!(bpf_map_lookup_elem_with_ref_bit => [LinuxSafe, XDP]);
};
