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
const _: () = {
    #[inline(never)]
    fn an_array_with_a_constant_1(value: Option<&mut [u8; 48]>) -> u64 {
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
    fn an_array_with_a_register_1(value: Option<&mut [u8; 48]>) -> u64 {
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
    fn an_array_with_a_variable_1(value: Option<&mut [u8; 48]>) -> u64 {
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
    fn array_with_a_signed_variable(value: Option<&mut [u8; 48]>) -> u64 {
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

    breaks!(
        an_array_with_a_constant_1,
        an_array_with_a_register_1,
        an_array_with_a_variable_1,
        array_with_a_signed_variable,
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
const _: () = {
    #[inline(never)]
    fn an_array_with_a_constant_2(value: Option<&mut [u8; 48]>) -> u64 {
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
    fn an_array_with_a_register_2(value: Option<&mut [u8; 48]>) -> u64 {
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
    fn an_array_with_a_variable_2(value: Option<&mut [u8; 48]>) -> u64 {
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
    fn array_with_no_floor_check(value: Option<&mut [u8; 48]>) -> u64 {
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
    fn with_a_invalid_max_check_1(value: Option<&mut [u8; 48]>) -> u64 {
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
        an_array_with_a_register_2,
        an_array_with_a_variable_2,
        array_with_no_floor_check,
        with_a_invalid_max_check_1,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_array_access.c:312`, `with_a_invalid_max_check_2`
/// ("invalid map access into an array with a invalid max check"): two
/// lookups of the 48-byte `map_hash_48b`, and `r0 += r8` adds the first value
/// pointer to the second before a 4-byte load at `foo`. `__failure
/// __msg("R0 pointer += pointer") __failure_unpriv`: the kernel ends the
/// load for both loaders.
const _: () = {
    #[inline(never)]
    fn with_a_invalid_max_check_2(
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

    breaks!(with_a_invalid_max_check_2 => [LinuxSafe, XDP]);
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
const _: () = {
    #[inline(never)]
    fn a_read_only_array_1_1(value: Option<&[u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        load32(r0, 0)
    }

    #[inline(never)]
    fn a_read_only_array_2_1(value: Option<&[u8; 48]>) -> u64 {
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
            low32(r2),
            core::ptr::with_exposed_provenance(offset(r3)),
            low32(r4),
            low32(r5),
        )
        .cast_unsigned()
    }

    #[inline(never)]
    fn a_read_only_array_1_2(value: Option<&[u8; 48]>) -> u64 {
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
    fn a_read_only_array_2_2(skb: *const u8, value: Option<&[u8; 48]>) -> u64 {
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
        bpf_skb_load_bytes(r1, low32(r2), r3, low32(r4)).cast_unsigned()
    }

    holds!(a_read_only_array_1_1, a_read_only_array_2_1 => [LinuxSafe, XDP]);
    breaks!(a_read_only_array_1_2, a_read_only_array_2_2 => [LinuxSafe, XDP]);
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
const _: () = {
    #[inline(never)]
    fn a_write_only_array_1_1(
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
    fn a_write_only_array_2_1(
        skb: *const u8,
        value: Option<&mut MaybeUninit<[u8; 48]>>,
    ) -> u64 {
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
        bpf_skb_load_bytes(r1, low32(r2), r3, low32(r4)).cast_unsigned()
    }

    #[inline(never)]
    fn a_write_only_array_1_2(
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
    fn a_write_only_array_2_2(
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
            low32(r2),
            core::ptr::with_exposed_provenance(offset(r3)),
            low32(r4),
            low32(r5),
        )
        .cast_unsigned()
    }

    holds!(a_write_only_array_1_1, a_write_only_array_2_1 => [LinuxSafe, XDP]);
    breaks!(a_write_only_array_1_2, a_write_only_array_2_2 => [LinuxSafe, XDP]);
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
    #[inline(never)]
    fn an_array_with_a_constant_no_nullness(map_array: *const u8) -> u64 {
        let key: u32 = 1;
        let val = bpf_map_lookup_elem(map_array, (&raw const key).cast());
        store32(val, 0, 4);
        load32(val, 0)
    }

    #[inline(never)]
    fn multiple_array_with_a_constant_no_nullness(map_array: *const u8) -> u64 {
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
        map_array: *const u8,
    ) -> u64 {
        let key: u32 = 0;
        let val = bpf_map_lookup_elem(map_array, (&raw const key).cast());
        store32(val, 0, 4);
        load32(val, 0)
    }

    #[inline(never)]
    fn a_pcpu_array_with_a_constant_no_nullness(
        map_array_pcpu: *const u8,
    ) -> u64 {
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
    #[inline(never)]
    fn an_array_with_a_constant_no_nullness_out_of_bounds(
        map_array: *const u8,
    ) -> u64 {
        let key: u32 = 3;
        let val = bpf_map_lookup_elem(map_array, (&raw const key).cast());
        store32(val, 0, 4);
        load32(val, 0)
    }

    #[inline(never)]
    fn an_array_with_a_constant_too_small(map_array: *const u8) -> u64 {
        let mut key = MaybeUninit::<u32>::uninit();
        let key = key.as_mut_ptr().cast::<u8>();
        bpf_probe_read_user(key, 4, core::ptr::null());
        store8(key, 0, 1);
        let val = bpf_map_lookup_elem(map_array, key);
        store32(val, 0, 4);
        load32(val, 0)
    }

    #[inline(never)]
    fn an_array_with_a_constant_too_big(map_array: *const u8) -> u64 {
        let key: u64 = 1;
        let val = bpf_map_lookup_elem(map_array, (&raw const key).cast());
        store32(val, 0, 4);
        load32(val, 0)
    }

    #[inline(never)]
    fn mixed_const_and_non_const_key_lookup(
        map_array: *const u8,
        random: u32,
    ) -> u64 {
        let rand = random;
        let key: u32 = if rand > 42 { 1 } else { rand };
        let val = bpf_map_lookup_elem(map_array, (&raw const key).cast());
        load32(val, 0)
    }

    #[inline(never)]
    fn key_lookup_at_invalid_fp(map_array: *const u8) -> u64 {
        let frame = [0_u8; 8];
        let mut r2 = frame.as_ptr().wrapping_add(8);
        r2 = r2.wrapping_add(4096);
        let r0 = bpf_map_lookup_elem(map_array, r2);
        load64(r0, 0)
    }

    #[inline(never)]
    fn non_stack_key_lookup(map_array: *const u8, global_key: &mut u32) -> u64 {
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
    fn doesnt_reject_irrelevant_maps(value: Option<&[u8; 48]>) -> u64 {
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
const _: () = {
    #[inline(never)]
    fn store_of_cleared_call_register(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(_value) = value else {
            return 0;
        };
        ended()
    }

    breaks!(store_of_cleared_call_register => [LinuxSafe, XDP]);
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
const _: () = {
    #[inline(never)]
    fn element_value_with_unaligned_store(value: Option<&mut [u8; 48]>) -> u64 {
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
    fn element_value_with_unaligned_load(value: Option<&mut [u8; 48]>) -> u64 {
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

    breaks!(
        element_value_with_unaligned_store,
        element_value_with_unaligned_load,
        is_preserved_across_register_spilling,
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
    fn share_map_lookup_elem_result(value: Option<&mut [u8; 8]>) -> u64 {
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
    fn map_value_or_null_1(value: Option<&mut [u8; 8]>) -> u64 {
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
    fn map_value_or_null_2(value: Option<&mut [u8; 8]>) -> u64 {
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
    fn map_value_or_null_3(value: Option<&mut [u8; 8]>) -> u64 {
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

    holds!(share_map_lookup_elem_result => [LinuxSafe, XDP]);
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
    holds!(with_2nd_lookup_in_branch => [LinuxSafe, XDP]);
};

/// `progs/verifier_value_or_null.c:183`, `map_access_from_else_condition`
/// ("invalid map access from else condition"): `index` at least 10 skips
/// `r1 += 1` and reaches `r1 <<= 2; r0 += r1` unbounded. `__failure
/// __msg("R0 unbounded memory access") __failure_unpriv __msg_unpriv("R0
/// leaks addr") __flag(BPF_F_ANY_ALIGNMENT)`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn map_access_from_else_condition(value: Option<&mut [u8; 48]>) -> u64 {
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

    breaks!(map_access_from_else_condition => [LinuxSafe, XDP]);
};

/// `progs/verifier_value_or_null.c:214`, `lookup_and_null_branch_prediction`
/// ("map lookup and null branch prediction"): `if r6 == 0` and `if r6 != 0`
/// on the answer cover both sides, so the write `r10 += 10` stands on a
/// dead path. `SEC("tc") __success __retval(0)`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn lookup_and_null_branch_prediction(value: Option<&mut [u8; 8]>) -> u64 {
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

    holds!(lookup_and_null_branch_prediction => [LinuxSafe, XDP]);
};

/// `progs/verifier_value_or_null.c:237`, `null_check_ids_in_regsafe`
/// ("MAP_VALUE_OR_NULL check_ids() in regsafe()"): `r9` and `r8` hold two
/// answers, `r9 = r8` runs where one time stamp stays at most the other,
/// and the 8-byte load through `r8` follows the null check of `r9` alone.
/// `SEC("cgroup/skb") __failure __msg("R8 invalid mem access
/// 'map_value_or_null'") __failure_unpriv __flag(BPF_F_TEST_STATE_FREQ)`:
/// the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn null_check_ids_in_regsafe(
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

    breaks!(null_check_ids_in_regsafe => [LinuxSafe, XDP]);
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
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro maps($(
        $name:ident($random:ident, $left:literal, $right:literal) |$r0:ident| $body:block
    )+) {
        $(
            #[inline(never)]
            fn $name(
                len: u32,
                $random: u32,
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
        )+
    }

    maps! {
        value_ptr_unknown_vs_const(random, 16, 48) |r0| {
            let r4 = load8(r0, 0);
            let r1 = if r4 == 1 { 3 } else { 6_u64.wrapping_neg() & 0x7 };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        value_ptr_const_vs_unknown(random, 16, 48) |r0| {
            let r4 = load8(r0, 0);
            let r1 = if r4 == 1 { 6_u64.wrapping_neg() & 0x7 } else { 3 };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        ptr_const_vs_const_ne(random, 16, 48) |r0| {
            let r4 = load8(r0, 0);
            let r1: u64 = if r4 == 1 { 5 } else { 3 };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        ptr_const_vs_const_eq(random, 16, 48) |r0| {
            let r4 = load8(r0, 0);
            let r1: u64 = if r4 == 1 { 5 } else { 5 };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        ptr_unknown_vs_unknown_eq(random, 16, 48) |r0| {
            let r4 = load8(r0, 0);
            let r1 = if r4 == 1 {
                6_u64.wrapping_neg() & 0x7
            } else {
                6_u64.wrapping_neg() & 0x7
            };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        ptr_unknown_vs_unknown_lt(random, 16, 48) |r0| {
            let r9 = u64::from(random);
            let r4 = load8(r0, 0);
            let r1 = if r4 == 1 { r9 & 0x7 } else { r9 & 0x3 };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        ptr_unknown_vs_unknown_gt(random, 16, 48) |r0| {
            let r9 = u64::from(random);
            let r4 = load8(r0, 0);
            let r1 = if r4 == 1 { r9 & 0x3 } else { r9 & 0x7 };
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        value_ptr_from_different_maps(random, 16, 48) |r0| {
            let r1 = r0.wrapping_add(4);
            let _r0 = load8(r1, 0);
        }
        known_scalar_from_different_maps(random, 16, 48) |r0| {
            let mut r0 = r0;
            r0 = r0.wrapping_sub(4);
            r0 = r0.wrapping_add(4);
            let _r0 = load8(r0, 0);
        }
        maps_but_same_value_properties(random, 48, 48) |r0| {
            let r1 = r0.wrapping_add(4);
            let _r0 = load8(r1, 0);
        }
    }

    holds!(
        ptr_const_vs_const_eq,
        ptr_unknown_vs_unknown_eq,
        value_ptr_from_different_maps,
        maps_but_same_value_properties,
        => [LinuxSafe, XDP]
    );
    breaks!(
        value_ptr_unknown_vs_const,
        value_ptr_const_vs_unknown,
        ptr_const_vs_const_ne,
        ptr_unknown_vs_unknown_lt,
        ptr_unknown_vs_unknown_gt,
        known_scalar_from_different_maps,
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
const _: () = {
    #[inline(never)]
    fn value_pointer_and_scalar_1(value: Option<&[u8; 48]>) -> u64 {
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
    fn value_pointer_and_scalar_2(value: Option<&[u8; 48]>) -> u64 {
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

    breaks!(
        value_pointer_and_scalar_1,
        value_pointer_and_scalar_2,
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
const _: () = {
    #[inline(never)]
    fn alu_with_different_scalars_1(value: Option<&[u8; 48]>) -> u64 {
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
    fn alu_with_different_scalars_2(map_array_48b: *const u8) -> u64 {
        let _r0: u64 = 1;
        let r1 = map_array_48b;
        let r6 = r1;
        let mut frame = [0_u8; 16];
        let r10 = frame.as_mut_ptr().wrapping_add(16);
        let r2 = r10.wrapping_offset(-16);
        let r7: u64 = 0;
        store64(r10, -16, r7);
        let r7 = bpf_map_delete_elem(r1, r2).cast_unsigned();
        let r1 = r6;
        let r2 = r10.wrapping_offset(-16);
        let r6 = bpf_map_delete_elem(r1, r2).cast_unsigned();
        let mut r8 = r6;
        r8 = r8.wrapping_add(r7);
        let mut r0 = r8;
        r0 = r0.wrapping_add(22);
        r0 = r0.wrapping_add(22);
        r0
    }

    #[inline(never)]
    fn alu_with_different_scalars_3() -> u64 {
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
        alu_with_different_scalars_2,
        alu_with_different_scalars_3,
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
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro arith($($name:ident |$r0:ident| $body:block)+) {
        $(
            #[inline(never)]
            fn $name(value: Option<&[u8; 48]>) -> u64 {
                let _key: u64 = 0;
                if let Some(value) = value {
                    let $r0 = value.as_ptr();
                    $body
                }
                1
            }
        )+
    }

    arith! {
        upper_oob_arith_test_1 |r0| {
            let r1: u64 = 48;
            let r0 = r0.wrapping_add(offset(r1)).wrapping_sub(offset(r1));
            let _r0 = load8(r0, 0);
        }
        upper_oob_arith_test_2 |r0| {
            let r1: u64 = 49;
            let r0 = r0.wrapping_add(offset(r1)).wrapping_sub(offset(r1));
            let _r0 = load8(r0, 0);
        }
        upper_oob_arith_test_3 |r0| {
            let r1: u64 = 47;
            let r0 = r0.wrapping_add(offset(r1)).wrapping_sub(offset(r1));
            let _r0 = load8(r0, 0);
        }
        lower_oob_arith_test_1 |r0| {
            let r0 = r0.wrapping_add(47).wrapping_sub(48);
            let _r0 = load8(r0, 0);
        }
        lower_oob_arith_test_2 |r0| {
            let r0 = r0.wrapping_add(47).wrapping_sub(48).wrapping_add(1);
            let _r0 = load8(r0, 0);
        }
        lower_oob_arith_test_3 |r0| {
            let r0 = r0.wrapping_add(47).wrapping_sub(47);
            let _r0 = load8(r0, 0);
        }
        access_known_scalar_value_ptr_1 |r0| {
            let r1: u64 = 4;
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        value_ptr_known_scalar_1 |r0| {
            let r0 = r0.wrapping_add(4);
            let _r1 = load8(r0, 0);
        }
        value_ptr_known_scalar_2_1 |r0| {
            let r0 = r0.wrapping_add(49);
            let _r1 = load8(r0, 0);
        }
        value_ptr_known_scalar_3 |r0| {
            let r0 = r0.wrapping_offset(-1);
            let _r1 = load8(r0, 0);
        }
        value_ptr_known_scalar_4 |r0| {
            let r0 = r0.wrapping_add(5).wrapping_offset(-2).wrapping_offset(-1);
            let _r1 = load8(r0, 0);
        }
        unknown_scalar_value_ptr_1 |r0| {
            let mut r1 = load8(r0, 0);
            r1 &= 0xf;
            let r1 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r1, 0);
        }
        value_ptr_unknown_scalar_1 |r0| {
            let mut r1 = load8(r0, 0);
            r1 &= 0xf;
            let r0 = r0.wrapping_add(offset(r1));
            let _r1 = load8(r0, 0);
        }
        access_value_ptr_value_ptr_1 |r0| {
            let r0 = r0.wrapping_add(offset(address(r0)));
            let _r1 = load8(r0, 0);
        }
        access_known_scalar_value_ptr_2 |r0| {
            let r1 = 4_u64.wrapping_sub(address(r0));
            let _r0 = load8(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        access_value_ptr_known_scalar |r0| {
            let r0 = r0.wrapping_sub(4);
            let _r1 = load8(r0, 0);
        }
        value_ptr_known_scalar_2_2 |r0| {
            let r1: u64 = 6;
            let r2: u64 = 4;
            let r0 = r0.wrapping_add(offset(r1)).wrapping_sub(offset(r2));
            let _r1 = load8(r0, 0);
        }
        access_unknown_scalar_value_ptr |r0| {
            let mut r1 = load8(r0, 0);
            r1 &= 0xf;
            let r1 = r1.wrapping_sub(address(r0));
            let _r0 = load8(core::ptr::with_exposed_provenance(offset(r1)), 0);
        }
        access_value_ptr_unknown_scalar |r0| {
            let mut r1 = load8(r0, 0);
            r1 &= 0xf;
            let r0 = r0.wrapping_sub(offset(r1));
            let _r1 = load8(r0, 0);
        }
        value_ptr_unknown_scalar_2_2 |r0| {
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
        lower_oob_arith_test_3,
        access_known_scalar_value_ptr_1,
        value_ptr_known_scalar_1,
        value_ptr_known_scalar_4,
        unknown_scalar_value_ptr_1,
        value_ptr_unknown_scalar_1,
        value_ptr_known_scalar_2_2,
        value_ptr_unknown_scalar_2_2,
        => [LinuxSafe, XDP]
    );
    breaks!(
        upper_oob_arith_test_1,
        upper_oob_arith_test_2,
        lower_oob_arith_test_1,
        lower_oob_arith_test_2,
        value_ptr_known_scalar_2_1,
        value_ptr_known_scalar_3,
        access_value_ptr_value_ptr_1,
        access_known_scalar_value_ptr_2,
        access_value_ptr_known_scalar,
        access_unknown_scalar_value_ptr,
        access_value_ptr_unknown_scalar,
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
const _: () = {
    #[inline(never)]
    fn value_ptr_known_scalar_5(value: Option<&[u8; 48]>) -> u64 {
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
    fn value_ptr_known_scalar_6(value: Option<&[u8; 48]>) -> u64 {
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
    fn value_ptr_n_known_scalar(value: Option<&mut [u8; 48]>) -> u64 {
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
    fn unknown_scalar_value_ptr_2(value: Option<&[u8; 48]>) -> u64 {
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
    fn unknown_scalar_value_ptr_3(value: Option<&[u8; 48]>) -> u64 {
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
    fn unknown_scalar_value_ptr_4(value: Option<&[u8; 48]>) -> u64 {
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
    fn value_ptr_unknown_scalar_2_1(value: Option<&[u8; 48]>) -> u64 {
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
    fn value_ptr_unknown_scalar_3(value: Option<&[u8; 48]>) -> u64 {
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
        value_ptr_known_scalar_6,
        value_ptr_n_known_scalar,
        unknown_scalar_value_ptr_2,
        value_ptr_unknown_scalar_2_1,
        value_ptr_unknown_scalar_3,
        => [LinuxSafe, XDP]
    );
    breaks!(
        unknown_scalar_value_ptr_3,
        unknown_scalar_value_ptr_4,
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
const _: () = {
    #[inline(never)]
    fn access_value_ptr_value_ptr_2(value: Option<&[u8; 48]>) -> u64 {
        let _key: u64 = 0;
        if let Some(value) = value {
            let r0 = value.as_ptr();
            let _r0 = address(r0).wrapping_sub(address(r0));
            return ended();
        }
        1
    }

    #[inline(never)]
    fn to_leak_tainted_dst_reg(value: Option<&mut [u8; 48]>) -> u64 {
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
        to_leak_tainted_dst_reg,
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
    fn _32bit_pkt_ptr_scalar(packet: &[u8]) -> u64 {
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
    fn _32bit_scalar_pkt_ptr(packet: &[u8]) -> u64 {
        let r8 = packet.len();
        let r7 = packet.as_ptr();
        let r6 = r7.wrapping_add(40);
        if 40 <= r8 {
            let w4 = low32(address(r6));
            let _w4 = w4.wrapping_sub(low32(address(r7)));
        }
        0
    }

    holds!(_32bit_pkt_ptr_scalar, _32bit_scalar_pkt_ptr => [LinuxSafe, XDP]);
};

/// `progs/verifier_value_illegal_alu.c:23` to `:95`, "map element value
/// illegal alu op, 1" to "4": the value pointer passes `r0 &= 8`, `w0 +=
/// 0`, `r0 /= 42` or `r0 = be64 r0` before an 8-byte store of 22 through
/// it. `__failure` with `__msg("R0 bitwise operator &= on pointer")`,
/// `__msg("R0 32-bit pointer arithmetic prohibited")`, `__msg("R0 pointer
/// arithmetic with /= operator")` and `__msg("invalid mem access
/// 'scalar'")`, each with `__failure_unpriv`: the kernel ends each load.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro illegal($($name:ident |$r0:ident| $op:expr;)+) {
        $(
            #[inline(never)]
            fn $name(value: Option<&mut [u8; 48]>) -> u64 {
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
        value_illegal_alu_op_1 |r0| r0 & 8;
        value_illegal_alu_op_2 |r0| u64::from(low32(r0).wrapping_add(0));
        value_illegal_alu_op_3 |r0| div64(r0, 42);
        value_illegal_alu_op_4 |r0| r0.swap_bytes();
    }

    breaks!(
        value_illegal_alu_op_1,
        value_illegal_alu_op_2,
        value_illegal_alu_op_3,
        value_illegal_alu_op_4,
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
const _: () = {
    #[inline(never)]
    fn value_illegal_alu_op_5(value: Option<&mut [u8; 48]>) -> u64 {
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
    fn map_ptr_illegal_alu_op(map_hash_48b: *const u8) -> u64 {
        let mut r0 = address(map_hash_48b);
        r0 = r0.wrapping_neg();
        let _ = r0;
        ended()
    }

    breaks!(value_illegal_alu_op_5, map_ptr_illegal_alu_op => [LinuxSafe, XDP]);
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
        flow_keys: *const u8,
        random: u32,
    ) -> u64 {
        let mut r7 = flow_keys;
        let mut r8 = u64::from(random);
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
            fn $name() -> u64 {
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
const _: () = {
    #[inline(never)]
    fn map_fd_for_function_call() -> u64 {
        let mut frame = [0_u8; 8];
        let r10 = frame.as_mut_ptr().wrapping_add(8);
        let r2: u64 = 0;
        store64(r10, -8, r2);
        ended()
    }

    #[inline(never)]
    fn check_return_value_before_access(value: Option<&mut [u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let r1: u64 = 0;
        store64(r0, 0, r1);
        address(r0)
    }

    #[inline(never)]
    fn access_memory_with_incorrect_alignment_1(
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
    fn access_memory_with_incorrect_alignment_2(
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

    breaks!(
        map_fd_for_function_call,
        check_return_value_before_access,
        access_memory_with_incorrect_alignment_1,
        access_memory_with_incorrect_alignment_2,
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
    #[inline(never)]
    fn mapofmaps_value_as_kfunc_mem_buf(
        skb: *const u8,
        outer_map: *const u8,
    ) -> u64 {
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
        outer_map: *const u8,
        len: u32,
    ) -> u64 {
        let key: u32 = 0;
        let inner = bpf_map_lookup_elem(outer_map, (&raw const key).cast());
        bpf_csum_diff(inner, 4, core::ptr::null(), 0, 0)
            .wrapping_add(i64::from(len))
            .cast_unsigned()
    }

    #[inline(never)]
    fn mapofmaps_value_as_helper_fixed_mem(outer_map: *const u8) -> u64 {
        let th = [0_u8; 20];
        let key: u32 = 0;
        let inner = bpf_map_lookup_elem(outer_map, (&raw const key).cast());
        bpf_tcp_raw_check_syncookie_ipv4(inner, th.as_ptr()).cast_unsigned()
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
    fn tcx1(foo: &i64) -> u64 {
        let buff = [b'8', b'4', b'\0'];
        bpf_strtol(buff.as_ptr(), 3, 0, (&raw const *foo).cast_mut());
        0
    }

    #[inline(never)]
    fn tcx2(bar: &mut i64) -> u64 {
        let buff = [b'8', b'4', b'\0'];
        bpf_strtol(buff.as_ptr(), 3, 0, bar);
        0
    }

    #[inline(never)]
    fn tcx3(bart: &mut i64) -> u64 {
        let buff = [b'8', b'4', b'\0'];
        bpf_strtol(buff.as_ptr(), 3, 0, bart);
        0
    }

    #[inline(never)]
    fn tcx4(skb: *const u8, ifindex: u32, foo: &i64) -> u64 {
        bpf_check_mtu(skb, ifindex, (&raw const *foo).cast_mut().cast(), 0, 0);
        0
    }

    #[inline(never)]
    fn tcx5(skb: *const u8, ifindex: u32, bar: &mut i64) -> u64 {
        bpf_check_mtu(skb, ifindex, (&raw mut *bar).cast(), 0, 0);
        0
    }

    #[inline(never)]
    fn tcx6(skb: *const u8, ifindex: u32, bart: &mut i64) -> u64 {
        bpf_check_mtu(skb, ifindex, (&raw mut *bart).cast(), 0, 0);
        0
    }

    #[inline(never)]
    fn tcx7(mark: u32, foo: &i64) -> u64 {
        let p = (&raw const *foo).cast_mut().cast::<u32>();
        // SAFETY: `p` names the first 4 bytes of the global `foo`.
        unsafe { p.write_volatile(mark) };
        0
    }

    #[inline(never)]
    fn bprm(foo: &i64, bart: &mut i64, random: u32) -> u64 {
        let len = random & 3;
        bpf_copy_from_user(
            (&raw const *foo).cast_mut().cast(),
            len,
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
            fn $name($value: &mut [u8; $len]) -> u64 {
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
            fn $name() -> u64 {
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
        cpu_id[0] = bpf_get_smp_processor_id().cast_signed();
        0
    }

    #[inline(never)]
    fn dump_percpu_data(
        value: *const u8,
        num_cpus: &u32,
        num_off: &i32,
        elem_sz: &i32,
        sum: &mut u32,
        run_iter: &mut bool,
    ) -> u64 {
        let mut pptr = value;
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

    holds!(update_percpu_data, dump_percpu_data => [LinuxSafe, XDP]);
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
    fn verifier_strncmp(fmt: &[u8; 8]) -> u64 {
        let test = *b"test\0";
        bpf_strncmp(test.as_ptr(), 5, fmt.as_ptr()).cast_unsigned()
    }

    #[inline(never)]
    fn verifier_snprintf(fmt: &[u8; 8], data: &i32) -> u64 {
        let args = [i64::from(*data).cast_unsigned()];
        let mut buf = [0_u8; 128];
        let len =
            bpf_snprintf(buf.as_mut_ptr(), 128, fmt.as_ptr(), args.as_ptr(), 8);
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
            $r0 = u64::from(bpf_get_prandom_u32());
            if $r0 != 0 {
                let r1 = $r10;
                store64(r1, $off, address($r6));
            }
        )+
    }

    #[inline(never)]
    fn scale_scale_test_1(context: *const u8) -> u64 {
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
    fn scale_scale_test_2(context: *const u8) -> u64 {
        nest1(context)
    }

    holds!(scale_scale_test_1, scale_scale_test_2 => [LinuxSafe, XDP]);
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
    fn global_percpu_data_rdonly_direct_read(value: &[u8; 8]) -> u64 {
        let r1 = value.as_ptr();
        load64(r1, 0)
    }

    #[inline(never)]
    fn global_percpu_data_rdonly_direct_write(value: &[u8; 8]) -> u64 {
        let r1 = value.as_ptr().cast_mut();
        let r0 = load64(r1, 0);
        store64(r1, 0, 0);
        r0
    }

    holds!(global_percpu_data_rdonly_direct_read => [LinuxSafe, XDP]);
    breaks!(global_percpu_data_rdonly_direct_write => [LinuxSafe, XDP]);
};
