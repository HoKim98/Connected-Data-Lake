use core::ptr;
use core::{
    mem::MaybeUninit,
    sync::atomic::{AtomicU64, Ordering::SeqCst},
};

use super::*;

/// Scalar and memory operations from `progs/verifier_array_access.c:52`.
/// The original accepts these address exits with privilege.
/// Here, scalar-exit rules make those paths negative; the scalar-return
/// companions preserve their input and memory boundaries as positive cases.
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

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn an_array_with_a_constant_1_scalar_return(
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_mut_ptr();
        let r1: u64 = 4;
        store64(r0, 0, r1);
        r1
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

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn an_array_with_a_register_1_scalar_return(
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
        r1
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

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn an_array_with_a_variable_1_scalar_return(
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let mut r1 = load32(r0, 0);
        if r1 >= 11 {
            return r1;
        }
        r1 <<= 2;
        r0 = r0.wrapping_add(offset(r1));
        let r1: u64 = 4;
        store64(r0, 0, r1);
        r1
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

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn array_with_a_signed_variable_scalar_return(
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
        r1
    }

    holds!(
        an_array_with_a_constant_1_scalar_return,
        an_array_with_a_register_1_scalar_return,
        an_array_with_a_variable_1_scalar_return,
        array_with_a_signed_variable_scalar_return     => [LinuxSafe, XDP]);

    breaks!(an_array_with_a_constant_1 => [LinuxSafe, XDP]);

    breaks!(an_array_with_a_register_1 => [LinuxSafe, XDP]);

    breaks!(an_array_with_a_variable_1 => [LinuxSafe, XDP]);

    breaks!(array_with_a_signed_variable => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_array_access.c:165`.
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
        with_a_invalid_max_check_1     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_array_access.c:312`.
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

    breaks!(
        with_a_invalid_max_check_2     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_array_access.c:345`.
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
            u64::from(low32(r2)),
            core::ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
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

    holds!(
        a_read_only_array_1_1,
        a_read_only_array_2_1     => [LinuxSafe, XDP]
    );
    breaks!(
        a_read_only_array_1_2     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_array_access.c:443`.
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
            u64::from(low32(r2)),
            core::ptr::with_exposed_provenance(offset(r3)),
            u64::from(low32(r4)),
            u64::from(low32(r5)),
        )
        .cast_signed()
        .cast_unsigned()
    }
    holds!(
        a_write_only_array_1_1     => [LinuxSafe, XDP]
    );
    breaks!(
        a_write_only_array_1_2,
        a_write_only_array_2_2     => [LinuxSafe, XDP]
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

    holds!(doesnt_reject_irrelevant_maps      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_value.c:22`.
const _: () = {
    #[inline(never)]
    fn store_of_cleared_call_register(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(_value) = value else {
            return 0;
        };
        ended()
    }

    breaks!(
        store_of_cleared_call_register     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_value.c:44`.
/// The original accepts these address exits with privilege.
/// Here, scalar-exit rules make those paths negative; the scalar-return
/// companions preserve their input and memory boundaries as positive cases.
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

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn element_value_with_unaligned_store_scalar_return(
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
        let r1: u64 = 24;
        store64(r7, -4, r1);
        r1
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

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn element_value_with_unaligned_load_scalar_return(
        value: Option<&mut [u8; 48]>,
    ) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_mut_ptr();
        let r1 = load32(r0, 0);
        if r1 >= 11 {
            return r1;
        }
        r0 = r0.wrapping_add(3);
        let _r7 = load64(r0, 0);
        let _r7 = load64(r0, 2);
        let r8 = r0;
        let _r7 = load64(r8, 0);
        let _r7 = load64(r8, 2);
        r0 = r0.wrapping_add(5);
        let _r7 = load64(r0, 0);
        let r7 = load64(r0, 4);
        r7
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
        let mut frame = core::mem::MaybeUninit::<[u8; 184]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(184);
        let slot = r10.wrapping_offset(-184);
        store64(slot, 0, address(r0));
        let r3 = core::ptr::with_exposed_provenance_mut::<u8>(offset(load64(
            slot, 0,
        )));
        let r1: u64 = 42;
        store64(r3, 0, r1);
        address(r0)
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn is_preserved_across_register_spilling_scalar_return(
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
        let mut frame = core::mem::MaybeUninit::<[u8; 184]>::uninit();
        let r10 = frame.as_mut_ptr().cast::<u8>().wrapping_add(184);
        let slot = r10.wrapping_offset(-184);
        store64(slot, 0, address(r0));
        let r3 = core::ptr::with_exposed_provenance_mut::<u8>(offset(load64(
            slot, 0,
        )));
        let r1: u64 = 42;
        store64(r3, 0, r1);
        r1
    }

    holds!(
        element_value_with_unaligned_store_scalar_return,
        element_value_with_unaligned_load_scalar_return,
        is_preserved_across_register_spilling_scalar_return     => [LinuxSafe, XDP]);

    breaks!(element_value_with_unaligned_store => [LinuxSafe, XDP]);

    breaks!(element_value_with_unaligned_load => [LinuxSafe, XDP]);

    breaks!(is_preserved_across_register_spilling => [LinuxSafe, XDP]);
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

    holds!(share_map_lookup_elem_result      => [LinuxSafe, XDP]);
    breaks!(
        map_value_or_null_1,
        map_value_or_null_2,
        map_value_or_null_3     => [LinuxSafe, XDP]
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

    breaks!(multiple_map_lookup_elem_calls      => [LinuxSafe, XDP]);
    holds!(with_2nd_lookup_in_branch      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_value_or_null.c:183`.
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

    breaks!(
        map_access_from_else_condition     => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_value_or_null.c:214`, `lookup_and_null_branch_prediction`
/// ("map lookup and null branch prediction"): `if r6 == 0` and `if r6 != 0`
/// on the answer cover both sides, so the write `r10 += 10` stands on a
/// dead path. `SEC("tc") __success __retval(0)`: the kernel loads the
/// program.
/// The original accepts these address exits for its declared program type.
/// Here, scalar-exit rules make those paths negative; the scalar-return
/// companions preserve their input and memory boundaries as positive cases.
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
        const PROGRAM: [u64; 3] = [
            core::polyasm::ebpf::instruction(0xb7, 0, 0, 0, 0),
            core::polyasm::ebpf::instruction(0x07, 10, 0, 0, 10),
            core::polyasm::ebpf::instruction(0x95, 0, 0, 0, 0),
        ];
        core::polyasm::ebpf::execute(&PROGRAM)
    }

    // The matching positive retains these operations and returns a scalar.
    #[inline(never)]
    fn lookup_and_null_branch_prediction_scalar_return(
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let _key: u64 = 10;
        let r0 =
            value.map_or(core::ptr::null_mut(), |value| value.as_mut_ptr());
        let r6 = r0;
        if r6.is_null() {
            return u64::from(!r6.is_null());
        }
        if !r6.is_null() {
            return u64::from(!r6.is_null());
        }
        const PROGRAM: [u64; 3] = [
            core::polyasm::ebpf::instruction(0xb7, 0, 0, 0, 0),
            core::polyasm::ebpf::instruction(0x07, 10, 0, 0, 10),
            core::polyasm::ebpf::instruction(0x95, 0, 0, 0, 0),
        ];
        core::polyasm::ebpf::execute(&PROGRAM)
    }

    holds!(lookup_and_null_branch_prediction_scalar_return      => [LinuxSafe, XDP]);

    breaks!(lookup_and_null_branch_prediction => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_value_or_null.c:237`.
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

    breaks!(
        null_check_ids_in_regsafe     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_value_ptr_arith.c:409`.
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

    holds!(value_pointer_and_scalar_1      => [LinuxSafe, XDP]);
    holds!(value_pointer_and_scalar_2      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/verifier_value_ptr_arith.c:518`.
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
        alu_with_different_scalars_3     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_value_ptr_arith.c:892`.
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
        unknown_scalar_value_ptr_3     => [LinuxSafe, XDP]
    );
    breaks!(
        unknown_scalar_value_ptr_4     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_value_ptr_arith.c:1344`.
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
        to_leak_tainted_dst_reg     => [LinuxSafe, XDP]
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

    holds!(
        _32bit_pkt_ptr_scalar,
        _32bit_scalar_pkt_ptr     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_value_illegal_alu.c:120`.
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

    breaks!(
        value_illegal_alu_op_5     => [LinuxSafe, XDP]
    );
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
        bad_offset_addx2     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_map_ret_val.c:16`.
const _: () = {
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
        check_return_value_before_access,
        access_memory_with_incorrect_alignment_1,
        access_memory_with_incorrect_alignment_2     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/verifier_const.c:13`.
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
    fn tcx7(mark: u32, foo: &i64) -> u64 {
        let p = (&raw const *foo).cast_mut().cast::<u32>();
        // SAFETY: `p` names the first 4 bytes of the global `foo`.
        unsafe { p.write_volatile(mark) };
        0
    }

    holds!(tcx2, tcx3     => [LinuxSafe, XDP]);
    breaks!(tcx1, tcx7     => [LinuxSafe, XDP]);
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
            fn $name( $value: &mut [u8; $len],) -> u64 {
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
        direct_map_access_write_test_19     => [LinuxSafe, XDP]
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
        direct_map_access_write_test_20     => [LinuxSafe, XDP]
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
        direct_map_access_invalid_insn_test_9     => [LinuxSafe, XDP]
    );
};

/// Scalar and memory operations from `progs/test_global_percpu_data.c:26`.
const _: () = {
    #[inline(never)]
    fn update_data_rows(
        struct_data: &mut [u8; 36],
        nums: &mut [i32; 7],
        data: &mut i32,
        run: &mut i32,
        set: &mut bool,
        cpu_id: &mut [i32; 1],
        scalars: &mut &[u64],
    ) -> u64 {
        let struct_data = struct_data.as_mut_ptr();
        store32(struct_data, 8 + 6 * 4, 0xc0de);
        store8(struct_data, 0, 1);
        store32(struct_data, 4, 1);
        nums[6] = 0xc0de;
        *data = 1;
        *run = run.wrapping_add(1);
        *set = true;
        cpu_id[0] = low32(next_scalar(scalars)).cast_signed();
        0
    }

    holds!(update_data_rows      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/test_global_percpu_data.c:43`.
const _: () = {
    #[inline(never)]
    fn verifier_strncmp(fmt: &[u8; 8]) -> u64 {
        let test = *b"test\0";
        bpf_strncmp(test.as_ptr(), 5, fmt.as_ptr())
    }

    breaks!(verifier_strncmp     => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `verifier/scale.c:1`.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro jumps($scalars:ident; $r0:ident, $r10:ident, $r6:ident; $($off:literal),+ $(,)?) {
        $(
            $r0 = next_scalar($scalars);
            if $r0 != 0 {
                let r1 = $r10;
                store64(r1, $off, address($r6));
            }
        )+
    }

    #[inline(never)]
    fn scale_scale_test_1(context: &[u64; 24], scalars: &mut &[u64]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        let mut frame = [0_u8; 512];
        let r10 = frame.as_mut_ptr().wrapping_add(512);
        let r6 = context;
        let mut r0: u64;
        // 128 copies of the 64 slots, 8192 groups in all
        rept!([0 0 0 0 0 0 0 1]
            jumps!(scalars; r0, r10, r6;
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
    fn nest7(r1: *const u8, scalars: &mut &[u64]) -> u64 {
        let mut frame = [0_u8; 288];
        let r10 = frame.as_mut_ptr().wrapping_add(288);
        let r6 = r1;
        let mut r0: u64;
        // 227 copies of the 36 slots, then 20 more groups: 8192 in all
        rept!([1 1 0 0 0 1 1 1]
            jumps!(scalars; r0, r10, r6;
                -16, -24, -32, -40, -48, -56, -64, -72, -80, -88, -96, -104,
                -112, -120, -128, -136, -144, -152, -160, -168, -176, -184,
                -192, -200, -208, -216, -224, -232, -240, -248, -256, -264,
                -272, -280, -288, -8,
            );
        );
        jumps!(scalars; r0, r10, r6;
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
            fn $name(r1: *const u8, scalars: &mut &[u64]) -> u64 {
                $next(r1, scalars)
            }
        )+
    }

    nest!(
        nest6 => nest7, nest5 => nest6, nest4 => nest5, nest3 => nest4,
        nest2 => nest3, nest1 => nest2,
    );

    #[inline(never)]
    fn scale_scale_test_2(context: &[u64; 24], scalars: &mut &[u64]) -> u64 {
        let context = core::ptr::from_ref(context).cast::<u8>();
        nest1(context, scalars)
    }

    holds!(scale_scale_test_1, scale_scale_test_2      => [LinuxSafe, XDP]);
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
    fn readonly_region_read(value: &[u8; 8]) -> u64 {
        let r1 = value.as_ptr();
        load64(r1, 0)
    }

    #[inline(never)]
    fn readonly_region_write(value: &[u8; 8]) -> u64 {
        let r1 = value.as_ptr().cast_mut();
        let r0 = load64(r1, 0);
        store64(r1, 0, 0);
        r0
    }

    holds!(readonly_region_read      => [LinuxSafe, XDP]);
    breaks!(readonly_region_write      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/test_global_map_resize.c:30`,
/// `prog_tests/global_map_resize.c`.
const _: () = {
    const BSS_ARRAY_LEN: usize = 2048;
    const DATA_ARRAY_LEN: usize = 1;

    #[inline(never)]
    fn bss_array_sum(
        pid: &i32,
        pid_tgid: u64,
        percpu_arr: &[i32],
        array: &[i32; 2048],
        sum: &mut i32,
        configuration_word: &i32,
        version_sink: &mut i64,
        scalars: &mut &[u64],
    ) -> u64 {
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *sum = percpu_arr[offset(next_scalar(scalars))];
        for i in 0..BSS_ARRAY_LEN {
            *sum = sum.wrapping_add(array[i]);
        }
        *version_sink = i64::from(*configuration_word);
        0
    }

    #[inline(never)]
    fn data_array_sum(
        pid: &i32,
        pid_tgid: u64,
        percpu_arr: &[i32],
        my_array: &[i32; 1],
        sum: &mut i32,
        configuration_word: &i32,
        version_sink: &mut i64,
        scalars: &mut &[u64],
    ) -> u64 {
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *sum = percpu_arr[offset(next_scalar(scalars))];
        for i in 0..DATA_ARRAY_LEN {
            *sum = sum.wrapping_add(my_array[i]);
        }
        *version_sink = i64::from(*configuration_word);
        0
    }

    #[inline(never)]
    fn test_1() -> u64 {
        0
    }

    holds!(test_1      => [LinuxSafe, XDP]);
    holds!(bss_array_sum, data_array_sum      => [LinuxSafe, XDP]);
};

const _: () = {
    const BSS_ARRAY_LEN: usize = 1;
    const DATA_ARRAY_LEN: usize = 2047;

    #[inline(never)]
    fn bss_array_sum(
        pid: &i32,
        pid_tgid: u64,
        percpu_arr: &[i32],
        array: &[i32; 1],
        sum: &mut i32,
        configuration_word: &i32,
        version_sink: &mut i64,
        scalars: &mut &[u64],
    ) -> u64 {
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *sum = percpu_arr[offset(next_scalar(scalars))];
        for i in 0..BSS_ARRAY_LEN {
            *sum = sum.wrapping_add(array[i]);
        }
        *version_sink = i64::from(*configuration_word);
        0
    }

    #[inline(never)]
    fn data_array_sum(
        pid: &i32,
        pid_tgid: u64,
        percpu_arr: &[i32],
        my_array: &[i32; 2048],
        sum: &mut i32,
        configuration_word: &i32,
        version_sink: &mut i64,
        scalars: &mut &[u64],
    ) -> u64 {
        if i64::from(*pid).cast_unsigned() != pid_tgid >> 32 {
            return 0;
        }
        *sum = percpu_arr[offset(next_scalar(scalars))];
        for i in 0..DATA_ARRAY_LEN {
            *sum = sum.wrapping_add(my_array[i]);
        }
        *version_sink = i64::from(*configuration_word);
        0
    }

    #[inline(never)]
    fn test_1() -> u64 {
        0
    }

    holds!(test_1      => [LinuxSafe, XDP]);
    holds!(bss_array_sum, data_array_sum      => [LinuxSafe, XDP]);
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
    fn skip_loop(res: &mut [u32; 3]) -> u64 {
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
    fn part_loop(res: &mut [u32; 3]) -> u64 {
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
    fn full_loop(res: &mut [u32; 3]) -> u64 {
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

    holds!(skip_loop, part_loop, full_loop      => [LinuxSafe, XDP]);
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
    static mut VAR2: i32 = 1;
    static mut VAR3: [u8; 16] = [0; 16];
    static mut VAR5: i32 = 5;
    static mut VAR6: i32 = 6;
    static mut LIBOUT1: i32 = 0;

    #[inline(never)]
    fn lib_perf_handler() -> u64 {
        0
    }

    holds!(lib_perf_handler      => [LinuxSafe, XDP]);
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
/// address of the weak `__ksym` `symbol_byte` into `output_sink1`;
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
        input_bss1: &i32,
        input_bss2: &i32,
        input_bss_weak: &i32,
        input_data1: &i32,
        input_data2: &i32,
        input_data_weak: &i32,
        configuration_word: &i32,
        configuration_flag: &bool,
        symbol_byte: &u8,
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
        *output_sink1 = i64::from(*configuration_word)
            .wrapping_add(i64::from(*configuration_flag))
            .wrapping_add(address(symbol_byte).cast_signed());
        0
    }

    #[inline(never)]
    fn handler2(
        input_bss1: &i32,
        input_bss2: &i32,
        input_bss_weak: &i32,
        input_data1: &i32,
        input_data2: &i32,
        input_data_weak: &i32,
        configuration_word: &i32,
        configuration_flag: &bool,
        another_symbol_byte: &u8,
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
        let sink = i64::from(*configuration_word)
            .wrapping_add(i64::from(*configuration_flag))
            .wrapping_add(address(another_symbol_byte).cast_signed());
        *output_sink2 = low32(sink.cast_unsigned()).cast_signed();
        0
    }

    holds!(handler1, handler2      => [LinuxSafe, XDP]);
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
    fn handler1(static_var1: &i64, static_var2: &i32, var1: &mut i32) -> u64 {
        let sum = i64::from(subprog(ROVAR1))
            .wrapping_add(*static_var1)
            .wrapping_add(i64::from(*static_var2));
        *var1 = low32(sum.cast_unsigned()).cast_signed();
        0
    }

    holds!(handler1      => [LinuxSafe, XDP]);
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
    fn handler2(static_var1: &i32, static_var2: &i32, var2: &mut i32) -> u64 {
        *var2 = subprog(low32(ROVAR2.cast_unsigned()).cast_signed())
            .wrapping_add(*static_var1)
            .wrapping_add(*static_var2);
        0
    }

    holds!(handler2      => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/set_global_vars.c:80`,
/// `prog_tests/test_veristat.c`.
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
            fn $name() -> u64 {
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
        test_set_global_vars_from_file_succeeds     => [LinuxSafe, XDP]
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
    fn prog() -> u64 {
        bounded(0, 0, 3)
    }

    holds!(prog      => [LinuxSafe, XDP]);
};

/// `progs/metadata_used.c`, the program of the block above with
/// `bpf_metadata_b` frozen at 2.
const _: () = {
    const BPF_METADATA_B: i32 = 2;

    #[inline(never)]
    fn prog() -> u64 {
        bounded(u64::from(BPF_METADATA_B != 0), 0, 3)
    }

    holds!(prog      => [LinuxSafe, XDP]);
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
    fn trie_free_exit(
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

    holds!(trie_free_exit      => [LinuxSafe, XDP]);
};

/// `test_lru_map.c:42` to `:92`, `copy_optional_value`: the
/// `sched_cls` program the runner loads for each lookup it checks against an
/// LRU map (`BPF_MAP_TYPE_LRU_HASH` and `BPF_MAP_TYPE_LRU_PERCPU_HASH` from
/// `create_map`, 8-byte keys and values): `r9` the address of the 8-byte
/// value of a fresh one-entry array map (`BPF_LD_MAP_VALUE(BPF_REG_9, 0,
/// 0)`), the key the runner writes into the `ld_imm64` of `r3` (`key`, an
/// argument of the body) stored at `r10 - 8` and handed to
/// `bpf_map_lookup_elem`, and for a found entry its 8 bytes copied into the
/// array value and 42 returned (1 for none). The runner states
/// `assert(!copy_optional_value(lru_map_fd, key, value))`, an
/// answer of 0 that the failed load (`pfd < 0`, -1) leaves out: the kernel
/// loads the program for both map types.
const _: () = {
    #[inline(never)]
    fn copy_optional_value(
        array_value: &mut [u8; 8],
        source: Option<&[u8; 8]>,
        key: u64,
    ) -> u64 {
        let r9 = array_value.as_mut_ptr();
        let _key: u64 = key;
        let Some(value) = source else {
            return 1;
        };
        store64(r9, 0, load64(value.as_ptr(), 0));
        42
    }

    holds!(copy_optional_value      => [LinuxSafe, XDP]);
};
