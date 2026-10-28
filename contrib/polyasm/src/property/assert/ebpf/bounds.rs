//! Bounds: the signed and unsigned, 64-bit and 32-bit ranges the kernel
//! tracks for a scalar through arithmetic, shifts, truncation and branches,
//! and the map value, context and packet accesses those ranges admit or end.
//!
//! The family gathers, below `tools/testing/selftests/bpf`:
//!
//! - `progs/verifier_bounds.c`: all 83 programs, `bounds_map_value_variant_1`
//!   to `range_within_cnum_cross_both_boundaries` (the subtraction, the zero-
//!   and sign-extended moves, the `reg_off + var_off + insn_off` programs, the
//!   truncations, the shifts, the `off+size` overflows, the mixed 32-bit and
//!   64-bit arithmetic, the `xor`, `or` and `mul` ranges, the boundary-crossing
//!   loops, the reg edges, the multiplications, the overflowing additions and
//!   subtractions, the cross-sign deductions, the tnum refinements, the signed
//!   and unsigned intersections, the `maybe_fork_scalars` programs,
//!   `deduce64_from_32_*`, `spec_ptr_alu_const_offset`).
//! - `progs/verifier_bounds_deduction.c`: `deducing_bounds_from_const_1` to
//!   `deducing_bounds_from_const_10`.
//! - `progs/verifier_bounds_deduction_non_const.c`:
//!   `deducing_bounds_from_non_const_1` to `deducing_bounds_from_non_const_30`.
//! - `progs/verifier_bounds_mix_sign_unsign.c`:
//!   `signed_and_unsigned_positive_bounds`,
//!   `checks_mixing_signed_and_unsigned`, `signed_and_unsigned_variant_2` to
//!   `signed_and_unsigned_variant_15`.
//! - `prog_tests/reg_bounds.c`: the 51 `crafted_cases[]` of
//!   `test_reg_bounds_crafted`, each case group in both orders (`crafted_0` to
//!   `crafted_50_reversed`), with the six comparisons and the poisoned side the
//!   generator's range analysis computes.

use super::*;

/// `progs/verifier_bounds.c:20` and `:51`, `bounds_map_value_variant_1` and
/// `bounds_map_value_variant_2` ("subtraction bounds (map value) variant 1"
/// and "variant 2"): two bytes of the 8-byte map value, each checked against
/// `0xff`, differ by `r1 -= r3`, a value from -255 to 255; variant 1 shifts
/// it right by 56, so the load through `r0 + r1` reaches 255, and variant 2
/// adds the difference itself. `__failure __msg("R0 max value is outside of
/// the allowed memory range") __failure_unpriv` and `__failure __msg("R0
/// min value is negative, either use unsigned index or do a if (index >=0)
/// check.") __msg_unpriv("R1 has unknown scalar with mixed signed
/// bounds")`: the kernel ends the load of both programs.
const _: () = {
    #[inline(never)]
    fn bounds_map_value_variant_1(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        let mut r1 = load8(r0, 0);
        if r1 > 0xff {
            return 0;
        }
        let r3 = load8(r0, 1);
        if r3 > 0xff {
            return 0;
        }
        r1 = r1.wrapping_sub(r3);
        r1 >>= 56;
        r0 = r0.wrapping_add(offset(r1));
        load8(r0, 0)
    }

    #[inline(never)]
    fn bounds_map_value_variant_2(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        let mut r1 = load8(r0, 0);
        if r1 > 0xff {
            return 0;
        }
        let r3 = load8(r0, 1);
        if r3 > 0xff {
            return 0;
        }
        r1 = r1.wrapping_sub(r3);
        r0 = r0.wrapping_add(offset(r1));
        load8(r0, 0)
    }

    breaks!(bounds_map_value_variant_1, bounds_map_value_variant_2 => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/verifier_bounds.c:82`, `subtraction_on_pointers_for_unpriv`
/// ("check subtraction on pointers for unpriv"): `r9 = r10 - r0` subtracts
/// the value pointer of key 9 from the frame pointer, and the program stores
/// `r9` into the value of key 0. `__success __failure_unpriv
/// __msg_unpriv("R9 pointer -= pointer prohibited") __retval(0)`: the kernel
/// ends the load for the unprivileged loader.
const _: () = {
    #[inline(never)]
    fn subtraction_on_pointers_for_unpriv(
        first: Option<&mut [u8; 8]>,
        second: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 8];
        let r6: u64 = 9;
        frame.copy_from_slice(&r6.to_le_bytes());
        let r0 = match first {
            Some(value) => address(value.as_ptr()),
            None => 0,
        };
        let mut r9 = address(frame.as_ptr_range().end);
        r9 = r9.wrapping_sub(r0);
        let r6: u64 = 0;
        frame.copy_from_slice(&r6.to_le_bytes());
        let Some(r0) = second else {
            return 0;
        };
        store64(r0.as_mut_ptr(), 0, r9);
        0
    }

    breaks!(subtraction_on_pointers_for_unpriv => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:115`, `based_on_zero_extended_mov` ("bounds
/// check based on zero-extended MOV"): `w2 = 0xffffffff` zero-extends, so
/// `r2 >>= 32` answers 0 and the load stays at offset 0 of the value.
/// `__success __success_unpriv __retval(0)`: the kernel loads the program
/// for both loaders.
const _: () = {
    #[inline(never)]
    fn based_on_zero_extended_mov(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        if let Some(value) = value {
            let mut r0 = value.as_ptr();
            let mut r2 = u64::from(0xffffffff_u32);
            r2 >>= 32;
            r0 = r0.wrapping_add(offset(r2));
            let _r0 = load8(r0, 0);
        }
        0
    }

    holds!(based_on_zero_extended_mov => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:145` and `:176`, `on_sign_extended_mov_test1`
/// and `on_sign_extended_mov_test2` ("bounds check based on sign-extended
/// MOV. test1" and "test2"): `r2 = 0xffffffff` sign-extends to all ones, so
/// `r2 >>= 32` answers `0xffffffff` and `r2 >>= 36` answers `0xfffffff`, and
/// the load through `r0 + r2` leaves the value. `__failure __msg("map_value
/// pointer and 4294967295") __failure_unpriv` and `__failure __msg("R0 min
/// value is outside of the allowed memory range") __failure_unpriv`: the
/// kernel ends the load of both programs.
const _: () = {
    #[inline(never)]
    fn on_sign_extended_mov_test1(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        if let Some(value) = value {
            let mut r0 = value.as_ptr();
            let mut r2 =
                i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
            r2 >>= 32;
            r0 = r0.wrapping_add(offset(r2));
            let _r0 = load8(r0, 0);
        }
        0
    }

    #[inline(never)]
    fn on_sign_extended_mov_test2(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        if let Some(value) = value {
            let mut r0 = value.as_ptr();
            let mut r2 =
                i64::from(0xffffffff_u32.cast_signed()).cast_unsigned();
            r2 >>= 36;
            r0 = r0.wrapping_add(offset(r2));
            let _r0 = load8(r0, 0);
        }
        0
    }

    breaks!(on_sign_extended_mov_test1, on_sign_extended_mov_test2 => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/verifier_bounds.c:207` and `:236`, `var_off_insn_off_test1` and
/// `var_off_insn_off_test2` ("bounds check based on reg_off + var_off +
/// insn_off. test1" and "test2"): the `mark` of the `tc` context, masked to
/// 0 or 1, plus `(1 << 29) - 1` (or `(1 << 30) - 1`) moves the value pointer,
/// which moves `(1 << 29) - 1` more before the load at offset 3; the null
/// pointer of a missing element reaches the same load. `__failure
/// __msg("map_value pointer offset 1073741822 is not allowed")` and
/// `__failure __msg("value 1073741823")`: the kernel ends the load of both
/// programs.
const _: () = {
    #[inline(never)]
    fn var_off_insn_off_test1(mark: u32, value: Option<&[u8; 8]>) -> u64 {
        let mut r6 = u64::from(mark);
        let _key: u64 = 0;
        let r0 = match value {
            Some(value) => {
                let mut r0 = value.as_ptr();
                r6 &= 1;
                r6 = r6.wrapping_add((1 << 29) - 1);
                r0 = r0.wrapping_add(offset(r6));
                r0.wrapping_add((1 << 29) - 1)
            }
            None => core::ptr::null(),
        };
        let _r0 = load8(r0, 3);
        0
    }

    #[inline(never)]
    fn var_off_insn_off_test2(mark: u32, value: Option<&[u8; 8]>) -> u64 {
        let mut r6 = u64::from(mark);
        let _key: u64 = 0;
        let r0 = match value {
            Some(value) => {
                let mut r0 = value.as_ptr();
                r6 &= 1;
                r6 = r6.wrapping_add((1 << 30) - 1);
                r0 = r0.wrapping_add(offset(r6));
                r0.wrapping_add((1 << 29) - 1)
            }
            None => core::ptr::null(),
        };
        let _r0 = load8(r0, 3);
        0
    }

    breaks!(var_off_insn_off_test1, var_off_insn_off_test2 => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/verifier_bounds.c:265`, `of_non_boundary_crossing_range` ("bounds
/// check after truncation of non-boundary-crossing range"): a value byte
/// plus `1 << 36` plus `0x7fffffff` keeps its low half from `0x7fffffff` to
/// `0x800000fe`, so `w1 -= 0x7fffffff` answers 0 to `0xff` and `r1 >>= 8`
/// answers 0. `__success __success_unpriv __retval(0)`: the kernel loads the
/// program for both loaders.
const _: () = {
    #[inline(never)]
    fn of_non_boundary_crossing_range(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        if let Some(value) = value {
            let mut r0 = value.as_ptr();
            let mut r1 = load8(r0, 0);
            let mut r2: u64 = 1;
            r2 <<= 36;
            r1 = r1.wrapping_add(r2);
            r1 = r1.wrapping_add(0x7fffffff);
            r1 = u64::from(low32(r1).wrapping_sub(0x7fffffff));
            r1 >>= 8;
            r0 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r0, 0);
        }
        0
    }

    holds!(of_non_boundary_crossing_range => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:301` and `:343`, `of_boundary_crossing_range_1`
/// and `of_boundary_crossing_range_2` ("bounds check after truncation of
/// boundary-crossing range (1)" and "(2)"): a value byte plus twice
/// `0xffffff80 >> 1` crosses `0x100000000`, so the truncation `w1 += 0` (or
/// `w1 = w1`) and the two subtractions leave either 0 to `0xff` or
/// `0xffffffff00000080` and above, and `r0 += r1` moves the value pointer
/// out of bounds. `__failure __msg("value -4294967168 makes map_value
/// pointer be out of bounds") __failure_unpriv`: the kernel ends the load of
/// both programs.
const _: () = {
    #[inline(never)]
    fn of_boundary_crossing_range_1(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let mut r1 = load8(r0, 0);
        r1 = r1.wrapping_add(0xffffff80 >> 1);
        r1 = r1.wrapping_add(0xffffff80 >> 1);
        r1 = u64::from(low32(r1).wrapping_add(0));
        r1 = r1.wrapping_sub(0xffffff80 >> 1);
        r1 = r1.wrapping_sub(0xffffff80 >> 1);
        let _r0 = r0.wrapping_add(offset(r1));
        0
    }

    #[inline(never)]
    fn of_boundary_crossing_range_2(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let mut r1 = load8(r0, 0);
        r1 = r1.wrapping_add(0xffffff80 >> 1);
        r1 = r1.wrapping_add(0xffffff80 >> 1);
        r1 = u64::from(low32(r1));
        r1 = r1.wrapping_sub(0xffffff80 >> 1);
        r1 = r1.wrapping_sub(0xffffff80 >> 1);
        let _r0 = r0.wrapping_add(offset(r1));
        0
    }

    breaks!(of_boundary_crossing_range_1, of_boundary_crossing_range_2 => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/verifier_bounds.c:389`, `after_wrapping_32_bit_addition` ("bounds
/// check after wrapping 32-bit addition"): `0x7fffffff + 0x7fffffff`
/// answers `0xfffffffe`, and `w1 += 2` wraps it to 0. `__success
/// __success_unpriv __retval(0)`: the kernel loads the program for both
/// loaders.
const _: () = {
    #[inline(never)]
    fn after_wrapping_32_bit_addition(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        if let Some(value) = value {
            let mut r0 = value.as_ptr();
            let mut r1: u64 = 0x7fffffff;
            r1 = r1.wrapping_add(0x7fffffff);
            r1 = u64::from(low32(r1).wrapping_add(2));
            r0 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r0, 0);
        }
        0
    }

    holds!(after_wrapping_32_bit_addition => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:421`, `:454` and `:489`,
/// `shift_with_oversized_count_operand`, `shift_of_maybe_negative_number`
/// and `shift_with_64_bit_input` ("bounds check after shift with oversized
/// count operand", "bounds check after right shift of maybe-negative
/// number", "bounds check after 32-bit right shift with 64-bit input"): `w1
/// <<= w2` by 32 leaves `r1 & 0xffff` unknown up to `0xffff`; a value byte
/// minus 1 shifted right twice by 8 answers 0 or `0xffffffffffff`; and `w1 =
/// (2 << 31) >> 31` answers 0, so `w1 -= 2` answers `0xfffffffe`; each moves
/// the value pointer out of bounds. `__failure __msg("R0 max value is
/// outside of the allowed memory range")`, `__failure __msg("R0 unbounded
/// memory access")` and `__failure __msg("math between map_value pointer
/// and 4294967294 is not allowed")`, each `__failure_unpriv`: the kernel
/// ends the load of each program.
const _: () = {
    #[inline(never)]
    fn shift_with_oversized_count_operand(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        if let Some(value) = value {
            let mut r0 = value.as_ptr();
            let r2: u64 = 32;
            let mut r1: u64 = 1;
            r1 = u64::from(low32(r1).wrapping_shl(low32(r2)));
            r1 &= 0xffff;
            r0 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r0, 0);
        }
        0
    }

    #[inline(never)]
    fn shift_of_maybe_negative_number(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        if let Some(value) = value {
            let mut r0 = value.as_ptr();
            let mut r1 = load8(r0, 0);
            r1 = r1.wrapping_sub(1);
            r1 >>= 8;
            r1 >>= 8;
            r0 = r0.wrapping_add(offset(r1));
            let _r0 = load8(r0, 0);
        }
        0
    }

    #[inline(never)]
    fn shift_with_64_bit_input(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let mut r1: u64 = 2;
        r1 <<= 31;
        r1 = u64::from(low32(r1) >> 31);
        r1 = u64::from(low32(r1).wrapping_sub(2));
        let _r0 = r0.wrapping_add(offset(r1));
        0
    }

    breaks!(
        shift_with_oversized_count_operand,
        shift_of_maybe_negative_number,
        shift_with_64_bit_input,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds.c:521` to `:599`, the four programs "bounds check
/// map access with off+size signed 32bit overflow. test1" to "test4"
/// (`size_signed_32bit_overflow_test1` to `_test4`): the value pointer moves
/// by `0x7ffffffe`, by three `0x1fffffff`, by minus two `0x1fffffff`, or by
/// `1000000 * 1000000`, and the program loads 8 bytes there (at offset 0, 0,
/// 2 and 2). `__failure` with `__msg("map_value pointer and 2147483646")`,
/// `__msg("pointer offset 1073741822")`, `__msg("pointer offset
/// -1073741822")` and `__msg("map_value pointer and 1000000000000")`, the
/// unprivileged loader ending each as well: the kernel ends the load of each
/// program.
const _: () = {
    #[inline(never)]
    fn size_signed_32bit_overflow_test1(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        r0 = r0.wrapping_add(0x7ffffffe);
        load64(r0, 0)
    }

    #[inline(never)]
    fn size_signed_32bit_overflow_test2(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        r0 = r0.wrapping_add(0x1fffffff);
        r0 = r0.wrapping_add(0x1fffffff);
        r0 = r0.wrapping_add(0x1fffffff);
        load64(r0, 0)
    }

    #[inline(never)]
    fn size_signed_32bit_overflow_test3(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        r0 = r0.wrapping_sub(0x1fffffff);
        r0 = r0.wrapping_sub(0x1fffffff);
        load64(r0, 2)
    }

    #[inline(never)]
    fn size_signed_32bit_overflow_test4(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let mut r0 = value.as_ptr();
        let mut r1: u64 = 1000000;
        r1 = r1.wrapping_mul(1000000);
        r0 = r0.wrapping_add(offset(r1));
        load64(r0, 2)
    }

    breaks!(
        size_signed_32bit_overflow_test1,
        size_signed_32bit_overflow_test2,
        size_signed_32bit_overflow_test3,
        size_signed_32bit_overflow_test4,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds.c:626` and `:655`,
/// `_32bit_and_64bit_arithmetic_test1` and `_32bit_and_64bit_arithmetic_test2`
/// ("bounds check mixed 32bit and 64bit arithmetic. test1" and "test2"): `r1 =
/// 0xffffffff00000001` keeps `w1 <= 1`, and `r1 += 1` keeps `w1 <= 2`; `w1 +=
/// 1` zero-extends to 2, below `r2 = 3`; so the load through the scalar `r0 -
/// 1` stands on a dead path (the unprivileged form translates it to `nospec`).
/// `__success __success_unpriv __retval(0)`: the kernel loads both programs for
/// both loaders.
const _: () = {
    #[inline(never)]
    fn _32bit_and_64bit_arithmetic_test1() -> u64 {
        let r0: u64 = 0;
        let mut r1 = i64::from(-1_i32).cast_unsigned();
        r1 <<= 32;
        r1 = r1.wrapping_add(1);
        if low32(r1) > 1 {
            return ended();
        }
        r1 = r1.wrapping_add(1);
        if low32(r1) > 2 {
            return ended();
        }
        r0
    }

    #[inline(never)]
    fn _32bit_and_64bit_arithmetic_test2() -> u64 {
        let r0: u64 = 0;
        let mut r1 = i64::from(-1_i32).cast_unsigned();
        r1 <<= 32;
        r1 = r1.wrapping_add(1);
        let r2: u64 = 3;
        r1 = u64::from(low32(r1).wrapping_add(1));
        if r1 > r2 {
            return ended();
        }
        r0
    }

    holds!(
        _32bit_and_64bit_arithmetic_test1,
        _32bit_and_64bit_arithmetic_test2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds.c:685`, `for_wa_0_wb_wa` ("assigning 32bit bounds
/// to 64bit for wA = 0, wB = wA"): `w9 = 0; w2 = w9` moves the packet pointer
/// by 0, and the 4-byte load at `r6` follows the check of `r6 + 8` against
/// `data_end`. `__success __retval(0) __flag(BPF_F_ANY_ALIGNMENT)`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn for_wa_0_wb_wa(packet: &[u8]) -> u64 {
        let r8 = packet.len();
        let r7 = packet.as_ptr();
        let r9 = u64::from(0_u32);
        let r2 = u64::from(low32(r9));
        let r6 = r7.wrapping_add(offset(r2));
        let r3 = offset(r2).wrapping_add(8);
        if r3 <= r8 {
            let _r5 = load32(r6, 0);
        }
        0
    }

    holds!(for_wa_0_wb_wa => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:715` to `:902`, the `xor` programs ("bounds
/// check for reg = 0, reg xor 1", "reg32 = 0, reg32 xor 1", "reg = 2, reg
/// xor 3", "reg > 0, reg xor 3", "reg32 > 0, reg32 xor 3"): each `xor`
/// leaves a value the following comparison decides, so the 8-byte load at
/// offset 8 of the 8-byte map value stands on a dead path (the unprivileged
/// form translates it to `nospec`). `__success __success_unpriv
/// __retval(0)`: the kernel loads each program for both loaders.
const _: () = {
    #[inline(never)]
    fn reg_0_reg_xor_1(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let mut r1: u64 = 0;
        r1 ^= 1;
        if r1 == 0 {
            let _r0 = load64(r0, 8);
        }
        0
    }

    #[inline(never)]
    fn reg32_0_reg32_xor_1(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let mut r1 = u64::from(0_u32);
        r1 = u64::from(low32(r1) ^ 1);
        if low32(r1) == 0 {
            let _r0 = load64(r0, 8);
        }
        0
    }

    #[inline(never)]
    fn reg_2_reg_xor_3(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let mut r1: u64 = 2;
        r1 ^= 3;
        if r1 == 0 {
            let _r0 = load64(r0, 8);
        }
        0
    }

    #[allow(unused_comparisons)]
    #[inline(never)]
    fn reg_0_reg_xor_3(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let mut r1 = load64(r0, 0);
        if r1 > 0 {
            r1 ^= 3;
            if r1 < 0 {
                let _r0 = load64(r0, 8);
            }
        }
        0
    }

    #[allow(unused_comparisons)]
    #[inline(never)]
    fn reg32_0_reg32_xor_3(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let mut r1 = load64(r0, 0);
        if low32(r1) > 0 {
            r1 = u64::from(low32(r1) ^ 3);
            if low32(r1) < 0 {
                let _r0 = load64(r0, 8);
            }
        }
        0
    }

    holds!(
        reg_0_reg_xor_1,
        reg32_0_reg32_xor_1,
        reg_2_reg_xor_3,
        reg_0_reg_xor_3,
        reg32_0_reg32_xor_3,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds.c:808` and `:835`, `reg_any_reg_xor_3` and
/// `reg32_any_reg32_xor_3` ("bounds check for reg = any, reg xor 3" and
/// "reg32 = any, reg32 xor 3"): the value word `xor 3` reaches 0, so the
/// 8-byte load at offset 8 of the 8-byte map value stands on a live path.
/// `__failure __msg("invalid access to map value") __msg_unpriv("invalid
/// access to map value")`: the kernel ends the load of both programs.
const _: () = {
    #[inline(never)]
    fn reg_any_reg_xor_3(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let mut r1 = load64(r0, 0);
        r1 ^= 3;
        if r1 == 0 {
            let _r0 = load64(r0, 8);
        }
        0
    }

    #[inline(never)]
    fn reg32_any_reg32_xor_3(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let mut r1 = load64(r0, 0);
        r1 = u64::from(low32(r1) ^ 3);
        if low32(r1) == 0 {
            let _r0 = load64(r0, 8);
        }
        0
    }

    breaks!(reg_any_reg_xor_3, reg32_any_reg32_xor_3 => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:930`, `:951` and `:972`, `non_const_xor_src_dst`,
/// `non_const_or_src_dst` and `non_const_mul_regs` ("bounds check for non
/// const xor src dst", "or src dst", "mul regs"): two random numbers masked
/// with `0xaf` and `0x1a0` (or `0xff` and `0x0f`) meet `^`, `|` or `*`.
/// `__success __log_level(2)` with `__msg("5: (af) r0 ^= r6 ;
/// R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=431,var_off=(0x0;
/// 0x1af))")`, the same range for `|=`, and
/// `R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=3825,var_off=(0x0;
/// 0xfff))` for `*=`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn non_const_xor_src_dst(random_r6: u32, random_r0: u32) -> u64 {
        let mut r6 = u64::from(random_r6);
        let mut r0 = u64::from(random_r0);
        r6 &= 0xaf;
        r0 &= 0x1a0;
        r0 ^= r6;
        r0
    }

    #[inline(never)]
    fn non_const_or_src_dst(random_r6: u32, random_r0: u32) -> u64 {
        let mut r6 = u64::from(random_r6);
        let mut r0 = u64::from(random_r0);
        r6 &= 0xaf;
        r0 &= 0x1a0;
        r0 |= r6;
        r0
    }

    #[inline(never)]
    fn non_const_mul_regs(random_r6: u32, random_r0: u32) -> u64 {
        let mut r6 = u64::from(random_r6);
        let mut r0 = u64::from(random_r0);
        r6 &= 0xff;
        r0 &= 0x0f;
        r0 = r0.wrapping_mul(r6);
        r0
    }

    holds!(non_const_xor_src_dst, non_const_or_src_dst, non_const_mul_regs => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/verifier_bounds.c:993` and `:1019`, `_32_bit_truncation_test_1`
/// and `_32_bit_truncation_test_2` ("bounds checks after 32-bit truncation.
/// test 1" and "test 2"): a 4-byte value word other than 0 above
/// `0x7fffffff`, or at 1 and above with `w1 s< 0`, returns the value
/// pointer itself. `__success __failure_unpriv __msg_unpriv("R0 leaks
/// addr") __retval(0)`: the kernel ends the load of both programs for the
/// unprivileged loader.
const _: () = {
    #[inline(never)]
    fn _32_bit_truncation_test_1(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let r1 = load32(r0, 0);
        if r1 == 0 {
            return 0;
        }
        if r1 > 0x7fffffff {
            return address(r0);
        }
        0
    }

    #[inline(never)]
    fn _32_bit_truncation_test_2(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        let Some(value) = value else {
            return 0;
        };
        let r0 = value.as_ptr();
        let r1 = load32(r0, 0);
        if r1.cast_signed() < 1 {
            return 0;
        }
        if low32(r1).cast_signed() < 0 {
            return address(r0);
        }
        0
    }

    breaks!(_32_bit_truncation_test_1, _32_bit_truncation_test_2 => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/verifier_bounds.c:1043` to `:1150`, the loops over a range that
/// crosses a boundary ("bound check with JMP_JLT for crossing 64-bit signed
/// boundary", "with JMP_JSLT for crossing 64-bit signed boundary", "for loop
/// upper bound greater than U32_MAX", "with JMP32_JLT for crossing 32-bit
/// signed boundary", "with JMP32_JSLT for crossing 32-bit signed
/// boundary"): the first packet byte plus `0x7fffffffffffff10`,
/// `0x100000000` or `0x7fffff10` bounds a counter that climbs from
/// `0x8000000000000000`, `0x100000000` or `0x80000000` by 1, the signed
/// forms leaving at `0x8000000000000fff` or `0x80000fff`. `__success
/// __retval(0)`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn crossing_64_bit_signed_boundary_1(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let r1 = 1;
        if r1 <= r3 {
            let mut r1 = load8(r2, 0);
            let mut r0: u64 = 0x7fffffffffffff10;
            r1 = r1.wrapping_add(r0);
            r0 = 0x8000000000000000;
            loop {
                r0 = r0.wrapping_add(1);
                if r0 >= r1 {
                    break;
                }
            }
        }
        0
    }

    #[inline(never)]
    fn crossing_64_bit_signed_boundary_2(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let r1 = 1;
        if r1 > r3 {
            return 0;
        }
        let mut r1 = load8(r2, 0);
        let mut r0: u64 = 0x7fffffffffffff10;
        r1 = r1.wrapping_add(r0);
        let r2: u64 = 0x8000000000000fff;
        r0 = 0x8000000000000000;
        loop {
            r0 = r0.wrapping_add(1);
            if r0.cast_signed() > r2.cast_signed() {
                return 0;
            }
            if r0.cast_signed() >= r1.cast_signed() {
                break;
            }
        }
        1
    }

    #[inline(never)]
    fn bound_greater_than_u32_max(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let r1 = 1;
        if r1 <= r3 {
            let mut r1 = load8(r2, 0);
            let mut r0: u64 = 0x100000000;
            r1 = r1.wrapping_add(r0);
            r0 = 0x100000000;
            loop {
                r0 = r0.wrapping_add(1);
                if r0 >= r1 {
                    break;
                }
            }
        }
        0
    }

    #[inline(never)]
    fn crossing_32_bit_signed_boundary_1(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let r1 = 1;
        if r1 <= r3 {
            let mut r1 = load8(r2, 0);
            let mut r0 = u64::from(0x7fffff10_u32);
            r1 = u64::from(low32(r1).wrapping_add(low32(r0)));
            r0 = u64::from(0x80000000_u32);
            loop {
                r0 = u64::from(low32(r0).wrapping_add(1));
                if low32(r0) >= low32(r1) {
                    break;
                }
            }
        }
        0
    }

    #[inline(never)]
    fn crossing_32_bit_signed_boundary_2(packet: &[u8]) -> u64 {
        let r2 = packet.as_ptr();
        let r3 = packet.len();
        let r1 = 1;
        if r1 > r3 {
            return 0;
        }
        let mut r1 = load8(r2, 0);
        let mut r0 = u64::from(0x7fffff10_u32);
        r1 = u64::from(low32(r1).wrapping_add(low32(r0)));
        let r2 = u64::from(0x80000fff_u32);
        r0 = u64::from(0x80000000_u32);
        loop {
            r0 = u64::from(low32(r0).wrapping_add(1));
            if low32(r0).cast_signed() > low32(r2).cast_signed() {
                return 0;
            }
            if low32(r0).cast_signed() >= low32(r1).cast_signed() {
                break;
            }
        }
        1
    }

    holds!(
        crossing_64_bit_signed_boundary_1,
        crossing_64_bit_signed_boundary_2,
        bound_greater_than_u32_max,
        crossing_32_bit_signed_boundary_1,
        crossing_32_bit_signed_boundary_2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds.c:1180` and `:1214`, `reg_not_equal_const` and
/// `reg_equal_const` ("bounds check with JMP_NE for reg edge" and "with
/// JMP_EQ for reg edge"): a random `r4 & 7` other than 0 passes as the
/// `len` of `bpf_skb_store_bytes`, whose `ARG_CONST_SIZE` takes 1 and above,
/// from the 8 frame bytes at `r10 - 8`. `__success __retval(0)`: the kernel
/// loads both programs.
const _: () = {
    #[inline(never)]
    fn reg_not_equal_const(context: *const u8, random: u32) -> u64 {
        let r6 = context;
        let mut frame = [0_u8; 8];
        let r1: u64 = 0;
        frame.copy_from_slice(&r1.to_le_bytes());
        let mut r4 = u64::from(random);
        r4 &= 7;
        if r4 == 0 {
            return 0;
        }
        let r2: u64 = 0;
        let r3 = frame.as_ptr();
        let r5: u64 = 0;
        let _r0 = bpf_skb_store_bytes(r6, low32(r2), r3, low32(r4), r5);
        0
    }

    #[inline(never)]
    fn reg_equal_const(context: *const u8, random: u32) -> u64 {
        let r6 = context;
        let mut frame = [0_u8; 8];
        let r1: u64 = 0;
        frame.copy_from_slice(&r1.to_le_bytes());
        let mut r4 = u64::from(random);
        r4 &= 7;
        if r4 != 0 {
            let r2: u64 = 0;
            let r3 = frame.as_ptr();
            let r5: u64 = 0;
            let _r0 = bpf_skb_store_bytes(r6, low32(r2), r3, low32(r4), r5);
        }
        0
    }

    holds!(reg_not_equal_const, reg_equal_const => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:1244` to `:1356`, the multiplications of two
/// random ranges ("multiply mixed sign bounds. test 1", "test 2", "multiply
/// negative bounds", "multiply bounds that don't cross signed boundary",
/// "multiplication overflow, result in unbounded reg. test 1", "test 2"),
/// each returning the second random number. `__success __log_level(2)`
/// with `__msg("r6 *= r7 {{.*}};
/// R6=scalar(smin=umin=0x1bc16d5cd4927ee1,smax=umax=0x1bc16d674ec80000,
/// smax32=0x7ffffeff,var_off=(0x1bc16d4000000000; 0x3ffffffeff))")`,
/// `R6=scalar(smin=smin32=-100,smax=smax32=200)`,
/// `R6=scalar(smin=umin=smin32=umin32=0x3ff280b0,
/// smax=umax=smax32=umax32=0x3fff0001,var_off=(0x3ff00000; 0xf81ff))`,
/// `R8=scalar(smin=0,smax=umax=0x7b96bb0a94a3a7cd,var_off=(0x0;
/// 0x7fffffffffffffff))` and `R6=scalar()` twice: the kernel loads each
/// program.
const _: () = {
    #[inline(never)]
    fn mult_mixed0_sign(random_r6: u32, random_r7: u32) -> u64 {
        let mut r6 = u64::from(random_r6);
        let r0 = u64::from(random_r7);
        let mut r7 = r0;
        r6 &= 0xf;
        r6 = r6.wrapping_sub(1000000000);
        r7 &= 0xf;
        r7 = r7.wrapping_sub(2000000000);
        let _r6 = r6.wrapping_mul(r7);
        r0
    }

    #[inline(never)]
    fn mult_mixed1_sign(random_r6: u32, random_r7: u32) -> u64 {
        let mut r6 = u64::from(random_r6);
        let r0 = u64::from(random_r7);
        let mut r7 = r0;
        r6 &= 0xf;
        r6 = r6.wrapping_sub(0xa);
        r7 &= 0xf;
        r7 = r7.wrapping_sub(0x14);
        let _r6 = r6.wrapping_mul(r7);
        r0
    }

    #[inline(never)]
    fn mult_sign_bounds(random_r6: u32, random_r7: u32) -> u64 {
        let r8: u64 = 0x7fff;
        let mut r6 = u64::from(random_r6);
        let r0 = u64::from(random_r7);
        let mut r7 = r0;
        r6 &= 0xa;
        r6 = r6.wrapping_sub(r8);
        r7 &= 0xf;
        r7 = r7.wrapping_sub(r8);
        let _r6 = r6.wrapping_mul(r7);
        r0
    }

    #[inline(never)]
    fn mult_no_sign_crossing(random: u32) -> u64 {
        let mut r6: u64 = 0xb;
        let r8: u64 = 0xb3c3f8c99262687;
        let r0 = u64::from(random);
        let r7 = r0;
        r6 &= r7;
        let _r8 = r8.wrapping_mul(r6);
        r0
    }

    #[inline(never)]
    fn mult_unsign_ovf(random_r6: u32, random_r7: u32) -> u64 {
        let r8: u64 = 0x7ffffffffff;
        let mut r6 = u64::from(random_r6);
        let r0 = u64::from(random_r7);
        let mut r7 = r0;
        r6 &= 0x7fffffff;
        r7 &= r8;
        let _r6 = r6.wrapping_mul(r7);
        r0
    }

    #[inline(never)]
    fn mult_sign_ovf(random_r6: u32, random_r7: u32) -> u64 {
        let r8: u64 = 0x7ffffffff;
        let mut r6 = u64::from(random_r6);
        let r0 = u64::from(random_r7);
        let mut r7 = r0;
        r6 &= 0xa;
        r6 = r6.wrapping_sub(r8);
        r7 &= 0x7fffffff;
        let _r6 = r6.wrapping_mul(r7);
        r0
    }

    holds!(
        mult_mixed0_sign,
        mult_mixed1_sign,
        mult_sign_bounds,
        mult_no_sign_crossing,
        mult_unsign_ovf,
        mult_sign_ovf,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds.c:1380` to `:1521`, the additions and
/// subtractions that overflow on every outcome or on some ("64-bit
/// addition, all outcomes overflow", "64-bit addition, partial overflow,
/// result in unbounded reg", "32-bit addition overflow, all outcomes
/// overflow", "32-bit addition, partial overflow, result in unbounded u32
/// bounds", and the four matching subtractions), each returning 0.
/// `__success __log_level(2) __retval(0)` with the ranges
/// `R3=scalar(umin=0x4000000000000000,umax=0xfffffffffffffffe)`,
/// `R3=scalar()`,
/// `R3=scalar(smin=umin=umin32=0x40000000,smax=umax=umax32=0xfffffffe,
/// var_off=(0x0; 0xffffffff))`,
/// `R3=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0; 0xffffffff))`,
/// `R3=scalar(umin=1,umax=0x8000000000000000)`, `R3=scalar(id=1-1)`,
/// `R3=scalar(smin=umin=umin32=1,smax=umax=umax32=0x80000000,var_off=(0x0;
/// 0xffffffff))` and `R3=scalar(smin=0,smax=umax=0xffffffff,var_off=(0x0;
/// 0xffffffff))`: the kernel loads each program.
const _: () = {
    #[inline(never)]
    fn add64_full_overflow(random: u32) -> u64 {
        let r4 = u64::from(random);
        let mut r3: u64 = 0xa000000000000000;
        r3 |= r4;
        let _r3 = r3.wrapping_add(r3);
        0
    }

    #[inline(never)]
    fn add64_partial_overflow(random: u32) -> u64 {
        let r4 = u64::from(random);
        let mut r3: u64 = 2;
        r3 |= r4;
        let _r3 = r3.wrapping_add(r3);
        0
    }

    #[inline(never)]
    fn add32_full_overflow(random: u32) -> u64 {
        let r4 = u64::from(random);
        let mut r3 = u64::from(0xa0000000_u32);
        r3 = u64::from(low32(r3) | low32(r4));
        let _r3 = u64::from(low32(r3).wrapping_add(low32(r3)));
        0
    }

    #[inline(never)]
    fn add32_partial_overflow(random: u32) -> u64 {
        let r4 = u64::from(random);
        let mut r3 = u64::from(2_u32);
        r3 = u64::from(low32(r3) | low32(r4));
        let _r3 = u64::from(low32(r3).wrapping_add(low32(r3)));
        0
    }

    #[inline(never)]
    fn sub64_full_overflow(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        let r2: u64 = 0x8000000000000000;
        r1 |= r2;
        let r3: u64 = 0;
        let _r3 = r3.wrapping_sub(r1);
        0
    }

    #[inline(never)]
    fn sub64_partial_overflow(random: u32) -> u64 {
        let r3 = u64::from(random);
        let r2: u64 = 1;
        let _r3 = r3.wrapping_sub(r2);
        0
    }

    #[inline(never)]
    fn sub32_full_overflow(random: u32) -> u64 {
        let mut r1 = u64::from(random);
        let r2 = u64::from(0x80000000_u32);
        r1 = u64::from(low32(r1) | low32(r2));
        let r3 = u64::from(0_u32);
        let _r3 = u64::from(low32(r3).wrapping_sub(low32(r1)));
        0
    }

    #[inline(never)]
    fn sub32_partial_overflow(random: u32) -> u64 {
        let r3 = u64::from(random);
        let r2 = u64::from(1_u32);
        let _r3 = u64::from(low32(r3).wrapping_sub(low32(r2)));
        0
    }

    holds!(
        add64_full_overflow,
        add64_partial_overflow,
        add32_full_overflow,
        add32_partial_overflow,
        sub64_full_overflow,
        sub64_partial_overflow,
        sub32_full_overflow,
        sub32_partial_overflow,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds.c:1539`, `jset_range_analysis` ("dead branch on
/// jset, does not result in invariants violation error"): a netns cookie
/// other than 0 meets `if r0 & 0xffffffff goto +0`, a jump onto the next
/// instruction. `__success __log_level(2) __retval(0)`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn jset_range_analysis(cookie: u64) -> u64 {
        let r0 = cookie;
        if r0 != 0 {
            'l0: {
                if r0 & 0xffffffff != 0 {
                    break 'l0;
                }
            }
        }
        0
    }

    holds!(jset_range_analysis => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:1577`, `bounds_deduct_negative_overlap` ("bounds
/// deduction cross sign boundary, negative overlap"): `w6 = (s8)w0` below
/// `0xf0000000` keeps `w6` from 0 to 127, so `r0 = (s8)r0 + r6 - (r6 + 400)`
/// ranges from -655 to -146 on both the signed and the unsigned side.
/// `__success __log_level(2) __msg("7: (1f) r0 -= r6 {{.*}}
/// R0=scalar(smin=smin32=-655,smax=smax32=-146,umin=0xfffffffffffffd71,
/// umax=0xffffffffffffff6e,umin32=0xfffffd71,umax32=0xffffff6e,
/// var_off=(0xfffffffffffffc00; 0x3ff))") __retval(0)`: the kernel loads the
/// program.
const _: () = {
    #[inline(never)]
    fn bounds_deduct_negative_overlap(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        let r3 = u64::from(low32(r0));
        let mut r6 =
            u64::from(i32::from(low8(r0).cast_signed()).cast_unsigned());
        r0 = i64::from(low8(r0).cast_signed()).cast_unsigned();
        if low32(r6) < 0xf0000000 {
            r0 = r0.wrapping_add(r6);
            r6 = r6.wrapping_add(400);
            r0 = r0.wrapping_sub(r6);
            'l0: {
                if r3 < r0 {
                    break 'l0;
                }
            }
        }
        0
    }

    holds!(bounds_deduct_negative_overlap => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:1621` and `:1655`, `bounds_deduct_positive_overlap`
/// and `bounds_deduct_two_overlaps` ("bounds deduction cross sign boundary,
/// positive overlap" and "two overlaps"): `r0 = (s8)r0` at or below
/// `0xffffffffffffff00` ranges from 0 to 127, so `r0 < 128` always jumps
/// over the write of the frame pointer; at or below `0xffffffffffffff80`
/// it keeps -128, so the write stands on a live path. `__success
/// __log_level(2) __msg("3: (2d) if r0 > r1 {{.*}}
/// R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=127,var_off=(0x0;
/// 0x7f))") __retval(0)` and `__failure __msg("3: (2d) if r0 > r1 {{.*}}
/// R0=scalar(smin=smin32=-128,smax=smax32=127)") __msg("frame pointer is
/// read only")`: the kernel loads the first program and ends the load of
/// the second.
const _: () = {
    #[inline(never)]
    fn bounds_deduct_positive_overlap(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        r0 = i64::from(low8(r0).cast_signed()).cast_unsigned();
        let r1: u64 = 0xffffffffffffff00;
        if r0 > r1 {
            return 0;
        }
        if r0 < 128 {
            return 0;
        }
        let _r10 = ended();
        0
    }

    #[inline(never)]
    fn bounds_deduct_two_overlaps(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        r0 = i64::from(low8(r0).cast_signed()).cast_unsigned();
        let r1: u64 = 0xffffffffffffff80;
        if r0 > r1 {
            return 0;
        }
        if r0 < 128 {
            return 0;
        }
        let _r10 = ended();
        0
    }

    holds!(bounds_deduct_positive_overlap => [LinuxSafe, XDP]);
    breaks!(bounds_deduct_two_overlaps => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:1674` and `:1694`, `jne_disagreeing_tnums` and
/// `jeq_disagreeing_tnums` ("dead jne branch due to disagreeing tnums" and
/// "dead jeq branch ..."): `r0 = (w0 >> 30) << 30` keeps its low 30 bits at
/// 0 and `r1 = r0 + 1024` sets bit 10, so `r1 != r0` always holds and the
/// write of the frame pointer stands on a dead path. `__success
/// __log_level(2)`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn jne_disagreeing_tnums(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        r0 = u64::from(low32(r0));
        r0 >>= 30;
        r0 <<= 30;
        let mut r1 = r0;
        r1 = r1.wrapping_add(1024);
        if r1 == r0 {
            let _r10 = ended();
        }
        r0
    }

    #[inline(never)]
    fn jeq_disagreeing_tnums(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        r0 = u64::from(low32(r0));
        r0 >>= 30;
        r0 <<= 30;
        let mut r1 = r0;
        r1 = r1.wrapping_add(1024);
        if r1 != r0 {
            return r0;
        }
        let _r10 = ended();
        r0
    }

    holds!(jne_disagreeing_tnums, jeq_disagreeing_tnums => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:1717`, `condition_jump_on_same_register`
/// ("conditional jump on same register, branch taken"): every comparison
/// of `r0 & 0x80000000` with itself decides the same way, so `r0 = 1` stands
/// on a dead path. `__not_msg("20: (b7) r0 = 1 {{.*}} R0=1") __success
/// __log_level(2) __retval(0)`: the kernel loads the program.
const _: () = {
    #[allow(clippy::eq_op, clippy::nonminimal_bool)]
    #[inline(never)]
    fn condition_jump_on_same_register(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        let r8 = u64::from(0x80000000_u32);
        r0 &= r8;
        if !(r0 == r0) {
            return 1;
        }
        if !(r0 >= r0) {
            return 1;
        }
        if !(r0.cast_signed() >= r0.cast_signed()) {
            return 1;
        }
        if !(r0 <= r0) {
            return 1;
        }
        if !(r0.cast_signed() <= r0.cast_signed()) {
            return 1;
        }
        if r0 != r0 {
            return 1;
        }
        if r0 > r0 {
            return 1;
        }
        if r0.cast_signed() > r0.cast_signed() {
            return 1;
        }
        if r0 < r0 {
            return 1;
        }
        if r0.cast_signed() < r0.cast_signed() {
            return 1;
        }
        0
    }

    holds!(condition_jump_on_same_register => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:1752` to `:1846`, `jset_on_same_register_1` to
/// `jset_on_same_register_5` ("jset on same register, constant value branch
/// taken", "scalar value branch taken", "scalar value unknown branch 1" to
/// "3"): `r0 & r0` of 0 and 1, of the ranges 1 to 2 and -2 to -1, and of the
/// ranges 0 to 1, -1 to 0 and -1 to 1, the last three reaching both `r0 = 0`
/// and `r0 = 1`. `__success __log_level(2)`, the first two `__retval(0)`
/// with `__not_msg` for `r0 = 1`, the last three `__msg` for both `r0 = 0`
/// and `r0 = 1`: the kernel loads each program.
const _: () = {
    #[allow(clippy::eq_op)]
    #[inline(never)]
    fn jset_on_same_register_1() -> u64 {
        let mut r0: u64 = 0;
        if r0 & r0 != 0 {
            return 1;
        }
        r0 = 1;
        if r0 & r0 == 0 {
            return 1;
        }
        0
    }

    #[allow(clippy::eq_op)]
    #[inline(never)]
    fn jset_on_same_register_2(random_1: u32, random_2: u32) -> u64 {
        let mut r0 = u64::from(random_1);
        r0 &= 0x1;
        r0 = r0.wrapping_add(1);
        if r0 & r0 == 0 {
            return 1;
        }
        let mut r0 = u64::from(random_2);
        r0 &= 0x1;
        r0 = r0.wrapping_sub(2);
        if r0 & r0 == 0 {
            return 1;
        }
        0
    }

    #[allow(clippy::eq_op)]
    #[inline(never)]
    fn jset_on_same_register_3(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        r0 &= 0x1;
        if r0 & r0 != 0 {
            return 1;
        }
        0
    }

    #[allow(clippy::eq_op)]
    #[inline(never)]
    fn jset_on_same_register_4(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        r0 &= 0x1;
        r0 = r0.wrapping_sub(1);
        if r0 & r0 != 0 {
            return 1;
        }
        0
    }

    #[allow(clippy::eq_op)]
    #[inline(never)]
    fn jset_on_same_register_5(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        r0 &= 0x2;
        r0 = r0.wrapping_sub(1);
        if r0 & r0 != 0 {
            return 1;
        }
        0
    }

    holds!(
        jset_on_same_register_1,
        jset_on_same_register_2,
        jset_on_same_register_3,
        jset_on_same_register_4,
        jset_on_same_register_5,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds.c:1877`, `:1903` and `:1931`,
/// `bounds_refinement_tnum_umax`, `bounds_refinement_tnum_umin` and
/// `bounds_refinement_tnum_middle` ("bounds refinement with single-value
/// tnum on umax", "on umin", "in middle of range"): `(r0 | 0xe0) & 0xf0`
/// other than `0xe0` is `0xf0`, `(r0 | 0xe1) & 0xf1` other than `0xf1` is
/// `0xe1`, and an `r0` with its low four bits 0 from `0x7cf` to `0x7df` is
/// `0x7d0`, so the write of the frame pointer stands on a dead path.
/// `__success __log_level(2)` with `__msg("3: (15) if r0 == 0xe0 {{.*}}
/// R0=240")`, `__msg("3: (15) if r0 == 0xf1 {{.*}} R0=225")` and
/// `__msg("3: (a5) if r0 < 0x7cf {{.*}} R0=2000")`: the kernel loads each
/// program.
const _: () = {
    #[inline(never)]
    fn bounds_refinement_tnum_umax(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        r0 |= 0xe0;
        r0 &= 0xf0;
        if r0 == 0xe0 {
            return r0;
        }
        if r0 == 0xf0 {
            return r0;
        }
        let _r10 = ended();
        r0
    }

    #[inline(never)]
    fn bounds_refinement_tnum_umin(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        r0 |= 0xe1;
        r0 &= 0xf1;
        if r0 == 0xf1 {
            return r0;
        }
        if r0 == 0xe1 {
            return r0;
        }
        let _r10 = ended();
        r0
    }

    #[inline(never)]
    fn bounds_refinement_tnum_middle(random: u32) -> u64 {
        let r0 = u64::from(random);
        if r0 & 0x0f != 0 {
            return r0;
        }
        if r0 > 0x7df {
            return r0;
        }
        if r0 < 0x7cf {
            return r0;
        }
        if r0 == 0x7d0 {
            return r0;
        }
        let _r10 = ended();
        r0
    }

    holds!(
        bounds_refinement_tnum_umax,
        bounds_refinement_tnum_umin,
        bounds_refinement_tnum_middle,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds.c:1952` and `:1971`,
/// `bounds_refinement_several_overlaps` and
/// `bounds_refinement_multiple_overlaps` ("bounds refinement: several
/// overlaps between tnum and u64" and "multiple overlaps ..."): the range 0
/// to 1 keeps 0 and the range `0xf` to `0x10` keeps `0xf`, so the write of
/// the frame pointer stands on a live path. `__failure __log_level(2)` with
/// `__msg("2: (25) if r0 > 0x1 {{.*}}
/// R0=scalar(smin=smin32=0,smax=umax=smax32=umax32=1,var_off=(0x0; 0x1))")`
/// and `__msg("2: (25) if r0 > 0x10 {{.*}}
/// R0=scalar(smin=umin=smin32=umin32=15,smax=umax=smax32=umax32=16,
/// var_off=(0x0; 0x1f))")`: the kernel ends the load of both programs.
const _: () = {
    #[allow(unused_comparisons)]
    #[inline(never)]
    fn bounds_refinement_several_overlaps(random: u32) -> u64 {
        let r0 = u64::from(random);
        if r0 < 0 {
            return r0;
        }
        if r0 > 1 {
            return r0;
        }
        if r0 == 1 {
            return r0;
        }
        let _r10 = ended();
        r0
    }

    #[inline(never)]
    fn bounds_refinement_multiple_overlaps(random: u32) -> u64 {
        let r0 = u64::from(random);
        if r0 < 0xf {
            return r0;
        }
        if r0 > 0x10 {
            return r0;
        }
        if r0 == 0x10 {
            return r0;
        }
        let _r10 = ended();
        r0
    }

    breaks!(
        bounds_refinement_several_overlaps,
        bounds_refinement_multiple_overlaps,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds.c:1985` and `:2000`,
/// `signed_unsigned_intersection32_case1` and
/// `signed_unsigned_intersection32_case2`: the `u32` range 3 to `U32_MAX`
/// meets the `s32` range `S32_MIN` to 1 only from `S32_MIN` to -1, and the
/// `u32` range 0 to `S32_MIN + 3` meets the `s32` range -3 to 5 only from 0
/// to 5, so the last comparison always jumps over the write of the frame
/// pointer. `__success`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn signed_unsigned_intersection32_case1(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        r0 = u64::from(low32(r0) & 0xffffffff);
        if low32(r0) < 0x3 {
            return r0;
        }
        if low32(r0).cast_signed() > 0x1 {
            return r0;
        }
        if low32(r0).cast_signed() < 0x0 {
            return r0;
        }
        let _r10 = ended();
        r0
    }

    #[inline(never)]
    fn signed_unsigned_intersection32_case2(random: u32) -> u64 {
        let mut r0 = u64::from(random);
        r0 = u64::from(low32(r0) & 0xffffffff);
        if low32(r0) > 0x80000003 {
            return r0;
        }
        if low32(r0).cast_signed() < -3 {
            return r0;
        }
        if low32(r0).cast_signed() > 5 {
            return r0;
        }
        if low32(r0) <= 5 {
            return r0;
        }
        let _r10 = ended();
        r0
    }

    holds!(
        signed_unsigned_intersection32_case1,
        signed_unsigned_intersection32_case2,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds.c:2029`,
/// `refinement_32bounds_not_overwriting_64bounds` ("bounds refinement:
/// 64bits ranges not overwritten by 32bits ranges"): `w0` from 2 to 3,
/// `r0 s<= 2` and `r0 <= 19` leave `r0 = 2`, so `r0 == 2` always jumps over
/// the write of the frame pointer. `__success __log_level(2)` with
/// `__msg("3: (65) if r0 s> 0x2 {{.*}}
/// R0=scalar(smin=0x8000000000000002,smax=2,smin32=umin32=2,smax32=umax32=3,
/// var_off{{.*}}))")` and `__msg("4: (25) if r0 > 0x13 {{.*}} R0=2")`: the
/// kernel loads the program.
const _: () = {
    #[inline(never)]
    fn refinement_32bounds_not_overwriting_64bounds(random: u32) -> u64 {
        let r0 = u64::from(random);
        if low32(r0) < 2 {
            return r0;
        }
        if low32(r0) > 3 {
            return r0;
        }
        if r0.cast_signed() > 2 {
            return r0;
        }
        if r0 > 19 {
            return r0;
        }
        if r0 == 2 {
            return r0;
        }
        let _r10 = ended();
        r0
    }

    holds!(refinement_32bounds_not_overwriting_64bounds => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:2045`, `:2073` and `:2104`,
/// `or_scalar_fork_rejects_oob`, `and_scalar_fork_still_works` and
/// `or_scalar_fork_allows_inbounds` ("maybe_fork_scalars: OR with constant
/// rejects OOB", "AND with constant still works", "OR with constant allows
/// in-bounds"): the value word `s>> 63` is 0 or -1, so `| 8` answers -1 or
/// 8, `& 4` answers 0 or 4 and `| 4` answers -1 or 4; past `r6 s< 0` the
/// byte load at `r9 + r6` reaches offset 8 of the 8-byte value in the first
/// program and stays inside it in the other two. `__failure __msg("invalid
/// access to map value")`, `__success __retval(0)` and `__success
/// __retval(0)`: the kernel ends the load of the first program and loads
/// the other two.
const _: () = {
    #[inline(never)]
    fn or_scalar_fork_rejects_oob(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        if let Some(value) = value {
            let mut r9 = value.as_ptr();
            let mut r6 = load64(r9, 0);
            r6 = (r6.cast_signed() >> 63).cast_unsigned();
            r6 |= 8;
            if r6.cast_signed() >= 0 {
                r9 = r9.wrapping_add(offset(r6));
                let _r0 = load8(r9, 0);
            }
        }
        0
    }

    #[inline(never)]
    fn and_scalar_fork_still_works(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        if let Some(value) = value {
            let mut r9 = value.as_ptr();
            let mut r6 = load64(r9, 0);
            r6 = (r6.cast_signed() >> 63).cast_unsigned();
            r6 &= 4;
            if r6.cast_signed() >= 0 {
                r9 = r9.wrapping_add(offset(r6));
                let _r0 = load8(r9, 0);
            }
        }
        0
    }

    #[inline(never)]
    fn or_scalar_fork_allows_inbounds(value: Option<&[u8; 8]>) -> u64 {
        let _key: u64 = 0;
        if let Some(value) = value {
            let mut r9 = value.as_ptr();
            let mut r6 = load64(r9, 0);
            r6 = (r6.cast_signed() >> 63).cast_unsigned();
            r6 |= 4;
            if r6.cast_signed() >= 0 {
                r9 = r9.wrapping_add(offset(r6));
                let _r0 = load8(r9, 0);
            }
        }
        0
    }

    breaks!(or_scalar_fork_rejects_oob => [LinuxSafe, XDP]);
    holds!(and_scalar_fork_still_works, or_scalar_fork_allows_inbounds => [
        LinuxSafe, XDP,
    ]);
};

/// `progs/verifier_bounds.c:2136`, `tnums_equal_impossible_constant` ("dead
/// branch: tnums give impossible constant if equal"): `w5` keeps its low two
/// bits 0 and `w7 = (r0 & 1) - 43` ranges from -43 to -42, whose only value
/// with the low two bits 0 is -44, so `w5 != w7` always jumps over the write
/// of the frame pointer. `__success`: the kernel loads the program.
const _: () = {
    #[inline(never)]
    fn tnums_equal_impossible_constant(random: u32) -> u64 {
        let r0 = u64::from(random);
        let mut r5 = r0;
        r5 &= 0xfffffffffffffffc;
        let mut r7 = r0;
        r7 &= 0x1;
        r7 = r7.wrapping_add_signed(-43);
        if low32(r5) == low32(r7) {
            let _r10 = ended();
        }
        r0
    }

    holds!(tnums_equal_impossible_constant => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:2172` and `:2210`,
/// `deduce64_from_32_before_block_start` and
/// `deduce64_from_32_wrapping_32bit`: the `u64` range `0x100000008` to
/// `0x300000001` with the `u32` range 2 to 5 refines to `0x200000002` to
/// `0x200000005`, and the `u64` range `0x100000006` to `0x2ffffffef` with
/// the `s32` range -16 to 5 refines to `0x1fffffff0` to `0x200000005`, so
/// both writes of the frame pointer stand on dead paths. `__success
/// __flag(BPF_F_TEST_REG_INVARIANTS)`: the kernel loads both programs.
const _: () = {
    #[inline(never)]
    fn deduce64_from_32_before_block_start(random: u32) -> u64 {
        let r0 = u64::from(random);
        let mut r1: u64 = 0x100000008;
        if r0 < r1 {
            return r0;
        }
        r1 = 0x300000001;
        if r0 > r1 {
            return r0;
        }
        if low32(r0) < 2 {
            return r0;
        }
        if low32(r0) > 5 {
            return r0;
        }
        let r2: u64 = 0x200000002;
        let r3: u64 = 0x200000005;
        if r0 < r2 {
            let _r10 = ended();
        }
        if r0 > r3 {
            let _r10 = ended();
        }
        r0
    }

    #[inline(never)]
    fn deduce64_from_32_wrapping_32bit(random: u32) -> u64 {
        let r0 = u64::from(random);
        let mut r1: u64 = 0x100000006;
        if r0 < r1 {
            return r0;
        }
        r1 = 0x2ffffffef;
        if r0 > r1 {
            return r0;
        }
        if low32(r0).cast_signed() < -16 {
            return r0;
        }
        if low32(r0).cast_signed() > 5 {
            return r0;
        }
        let r1: u64 = 0x1fffffff0;
        let r2: u64 = 0x200000005;
        if r0 < r1 {
            let _r10 = ended();
        }
        if r0 > r2 {
            let _r10 = ended();
        }
        r0
    }

    holds!(
        deduce64_from_32_before_block_start,
        deduce64_from_32_wrapping_32bit,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds.c:2244`, `spec_ptr_alu_const_offset`: the time
/// spilled at `r10 - 16` and filled back, at most `0x40000000` and `s<= 1`,
/// is 0 or 1, and moves the 8-byte map value pointer before the byte store
/// of its own low byte. `__success __success_unpriv
/// __flag(BPF_F_TEST_REG_INVARIANTS)`: the kernel loads the program for
/// both loaders.
const _: () = {
    #[inline(never)]
    fn spec_ptr_alu_const_offset(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let mut frame = [0_u8; 16];
        let r10 = frame.len();
        let r0 = time;
        frame[r10 - 16..r10 - 8].copy_from_slice(&r0.to_le_bytes());
        let r1: u64 = 0;
        frame[r10 - 8..r10].copy_from_slice(&r1.to_le_bytes());
        if let Some(value) = value {
            let mut r0 = value.as_mut_ptr();
            let r1 = u64::from_le_bytes([
                frame[0], frame[1], frame[2], frame[3], frame[4], frame[5],
                frame[6], frame[7],
            ]);
            let r2: u64 = 0x40000000;
            if r1 <= r2 && r1.cast_signed() <= 1 {
                r0 = r0.wrapping_add(offset(r1));
                let _r9 = r0;
                store8(r0, 0, r1);
            }
        }
        0
    }

    holds!(spec_ptr_alu_const_offset => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds.c:2280`, `range_within_cnum_cross_both_boundaries`:
/// a random number at most `0x80000020` plus `0x7FFFFFF0` (path 1) and a
/// second random number from `0x100` to `0x200` (path 2) meet at `if r0 !=
/// 0x100`, which path 2 fails, so the division by the immediate zero stands
/// on a live path. `__failure __msg("div by zero")
/// __flag(BPF_F_TEST_STATE_FREQ)`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn range_within_cnum_cross_both_boundaries(
        random_1: u32,
        random_2: u32,
    ) -> u64 {
        let mut r0 = u64::from(random_1);
        let r1: u64 = 0x80000020;
        if r0 <= r1 {
            r0 = r0.wrapping_add(0x7FFFFFF0);
        } else {
            r0 = u64::from(random_2);
            if r0 < 0x100 {
                return r0;
            }
            if r0 > 0x200 {
                return r0;
            }
        }
        if r0 == 0x100 {
            r0 = ended();
        }
        r0
    }

    breaks!(range_within_cnum_cross_both_boundaries => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds_deduction.c:12` to `:144`, "check deducing bounds
/// from const, 1" to "9" (`deducing_bounds_from_const_1` to `_9`): a known
/// `r0` of 1, 0 or `~0` meets a signed comparison with 0 or 1 on the way to
/// `r0 -= r1` (a scalar minus the context pointer), `r1 -= r0` or `r6 -=
/// r0` (the context pointer minus a scalar), or `r1 += r0` followed by the
/// 4-byte load of `mark` (`offsetof(struct __sk_buff, mark)`, 8) through the
/// moved context pointer. Programs 2 and 4 move the context pointer by the
/// known 1 and 0 and load for the privileged loader alone (`__success
/// __failure_unpriv __msg_unpriv("R1 has pointer with unsupported alu
/// operation")`, `__retval(1)` and `__retval(0)`); the others end with
/// `__msg("R0 tried to subtract pointer from scalar")`, `__msg("dereference
/// of modified ctx ptr")` or `__msg("negative offset ctx ptr R1 off=-1
/// disallowed")`, each `__msg_unpriv("R1 has pointer with unsupported alu
/// operation")`: the kernel ends the load of each program.
const _: () = {
    #[inline(never)]
    fn deducing_bounds_from_const_1(context: *const u8) -> u64 {
        let mut r0: u64 = 1;
        'l0: {
            if r0.cast_signed() >= 1 {
                break 'l0;
            }
        }
        r0 = r0.wrapping_sub(address(context));
        r0
    }

    #[inline(never)]
    fn deducing_bounds_from_const_2(context: *const u8) -> u64 {
        let r1 = context;
        let r0: u64 = 1;
        if r0.cast_signed() < 1 {
            return r0;
        }
        if r0.cast_signed() > 1 {
            return r0;
        }
        let _r1 = r1.wrapping_sub(offset(r0));
        r0
    }

    #[inline(never)]
    fn deducing_bounds_from_const_3(context: *const u8) -> u64 {
        let mut r0: u64 = 0;
        'l0: {
            if r0.cast_signed() <= 0 {
                break 'l0;
            }
        }
        r0 = r0.wrapping_sub(address(context));
        r0
    }

    #[inline(never)]
    fn deducing_bounds_from_const_4(context: *const u8) -> u64 {
        let r6 = context;
        let r0: u64 = 0;
        if r0.cast_signed() > 0 {
            return r0;
        }
        if r0.cast_signed() < 0 {
            return r0;
        }
        let _r6 = r6.wrapping_sub(offset(r0));
        r0
    }

    #[inline(never)]
    fn deducing_bounds_from_const_5(context: *const u8) -> u64 {
        let mut r0: u64 = 0;
        if r0.cast_signed() < 1 {
            r0 = r0.wrapping_sub(address(context));
        }
        r0
    }

    #[inline(never)]
    fn deducing_bounds_from_const_6(context: *const u8) -> u64 {
        let mut r0: u64 = 0;
        if r0.cast_signed() < 0 {
            return r0;
        }
        r0 = r0.wrapping_sub(address(context));
        r0
    }

    #[inline(never)]
    fn deducing_bounds_from_const_7(context: *const u8) -> u64 {
        let mut r1 = context;
        let r0 = i64::from(!0_i32).cast_unsigned();
        'l0: {
            if r0.cast_signed() >= 0 {
                break 'l0;
            }
        }
        r1 = r1.wrapping_sub(offset(r0));
        load32(r1, 8)
    }

    #[inline(never)]
    fn deducing_bounds_from_const_8(context: *const u8) -> u64 {
        let mut r1 = context;
        let r0 = i64::from(!0_i32).cast_unsigned();
        if r0.cast_signed() < 0 {
            r1 = r1.wrapping_add(offset(r0));
        }
        load32(r1, 8)
    }

    #[inline(never)]
    fn deducing_bounds_from_const_9(context: *const u8) -> u64 {
        let mut r0: u64 = 0;
        'l0: {
            if r0.cast_signed() >= 0 {
                break 'l0;
            }
        }
        r0 = r0.wrapping_sub(address(context));
        r0
    }

    breaks!(
        deducing_bounds_from_const_1,
        deducing_bounds_from_const_2,
        deducing_bounds_from_const_3,
        deducing_bounds_from_const_4,
        deducing_bounds_from_const_5,
        deducing_bounds_from_const_6,
        deducing_bounds_from_const_7,
        deducing_bounds_from_const_8,
        deducing_bounds_from_const_9,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds_deduction.c:159`, `deducing_bounds_from_const_10`
/// ("check deducing bounds from const, 10"): a random `r0` minus the context
/// pointer saved in `r6`. `__failure __msg("math between ctx pointer and
/// register with unbounded min value is not allowed") __failure_unpriv`:
/// the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn deducing_bounds_from_const_10(context: *const u8, random: u32) -> u64 {
        let r6 = context;
        let r0: u64 = 0;
        'l0: {
            if r0.cast_signed() <= 0 {
                break 'l0;
            }
        }
        let mut r0 = u64::from(random);
        r0 = r0.wrapping_sub(address(r6));
        r0
    }

    breaks!(deducing_bounds_from_const_10 => [LinuxSafe, XDP]);
};

/// `progs/verifier_bounds_deduction_non_const.c:10` to `:620`, "check
/// deducing bounds from non-const, jmp64, ..." and "... jmp32, ..."
/// (`deducing_bounds_from_non_const_1` to `_30`): the time in `r0` meets
/// a comparison with a constant, then a comparison with the constant `r2`
/// (or `w2`) that the first decides, so the subtraction of the context
/// pointer from `r0` (`R0 tried to subtract pointer from scalar` wherever
/// the kernel reaches it) stands on a dead path. Each row spells one
/// program: its line, its name, the first comparison (the `exit` of `r0 =
/// 0` on its taken side), `r2`, then the comparison that leads to the
/// subtraction or to the `exit`. `__success __retval(0)`: the kernel loads
/// each program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro deduce {
        ($line:literal $name:ident($r0:ident, $r2:ident = $value:expr):
            $(if $first:expr,)? subtract if $second:expr) => {
            #[inline(never)]
            fn $name(context: *const u8, time: u64) -> u64 {
                let $r0 = time;
                $(
                    if $first {
                        return 0;
                    }
                )?
                let $r2: u64 = $value;
                if $second {
                    return $r0.wrapping_sub(address(context));
                }
                0
            }

            holds!($name => [LinuxSafe, XDP]);
        },
        ($line:literal $name:ident($r0:ident, $r2:ident = $value:expr):
            $(if $first:expr,)? exit if $second:expr) => {
            #[inline(never)]
            fn $name(context: *const u8, time: u64) -> u64 {
                let $r0 = time;
                $(
                    if $first {
                        return 0;
                    }
                )?
                let $r2: u64 = $value;
                if $second {
                    return 0;
                }
                $r0.wrapping_sub(address(context))
            }

            holds!($name => [LinuxSafe, XDP]);
        },
    }

    deduce!(10 deducing_bounds_from_non_const_1(r0, r2 = 2):
        if r0 < 3, subtract if r0 == r2);
    deduce!(31 deducing_bounds_from_non_const_2(r0, r2 = 4):
        if r0 > 3, subtract if r0 == r2);
    deduce!(52 deducing_bounds_from_non_const_3(r0, r2 = 2):
        if r0 < 3, exit if r0 != r2);
    deduce!(74 deducing_bounds_from_non_const_4(r0, r2 = 4):
        if r0 > 3, exit if r0 != r2);
    deduce!(96 deducing_bounds_from_non_const_5(r0, r2 = u64::from(3_u32)):
        if low32(r0) < 4, subtract if low32(r0) == low32(r2));
    deduce!(117 deducing_bounds_from_non_const_6(r0, r2 = u64::from(5_u32)):
        if low32(r0) > 4, subtract if low32(r0) == low32(r2));
    deduce!(138 deducing_bounds_from_non_const_7(r0, r2 = u64::from(2_u32)):
        if low32(r0) < 3, exit if low32(r0) != low32(r2));
    deduce!(160 deducing_bounds_from_non_const_8(r0, r2 = u64::from(4_u32)):
        if low32(r0) > 3, exit if low32(r0) != low32(r2));
    deduce!(182 deducing_bounds_from_non_const_9(r0, r2 = 0):
        subtract if r2 > r0);
    deduce!(201 deducing_bounds_from_non_const_10(r0, r2 = 4):
        if r0 < 4, subtract if r2 > r0);
    deduce!(222 deducing_bounds_from_non_const_11(r0, r2 = 3):
        if r0 < 4, subtract if r2 >= r0);
    deduce!(243 deducing_bounds_from_non_const_12(r0, r2 = 4):
        if r0 > 4, subtract if r2 < r0);
    deduce!(264 deducing_bounds_from_non_const_13(r0, r2 = 4):
        if r0 >= 4, subtract if r2 <= r0);
    deduce!(285 deducing_bounds_from_non_const_14(r0, r2 = 2):
        if r0 < 3, subtract if r2 == r0);
    deduce!(306 deducing_bounds_from_non_const_15(r0, r2 = 4):
        if r0.cast_signed() < 4, subtract if r2.cast_signed() > r0.cast_signed());
    deduce!(327 deducing_bounds_from_non_const_16(r0, r2 = 3):
        if r0.cast_signed() < 4, subtract if r2.cast_signed() >= r0.cast_signed());
    deduce!(348 deducing_bounds_from_non_const_17(r0, r2 = 4):
        if r0.cast_signed() > 4, subtract if r2.cast_signed() < r0.cast_signed());
    deduce!(369 deducing_bounds_from_non_const_18(r0, r2 = 5):
        if r0.cast_signed() > 4, subtract if r2.cast_signed() <= r0.cast_signed());
    deduce!(390 deducing_bounds_from_non_const_19(r0, r2 = 2):
        if r0 < 3, exit if r2 != r0);
    deduce!(412 deducing_bounds_from_non_const_20(r0, r2 = u64::from(0_u32)):
        subtract if low32(r2) > low32(r0));
    deduce!(431 deducing_bounds_from_non_const_21(r0, r2 = u64::from(4_u32)):
        if low32(r0) < 4, subtract if low32(r2) > low32(r0));
    deduce!(452 deducing_bounds_from_non_const_22(r0, r2 = u64::from(3_u32)):
        if low32(r0) < 4, subtract if low32(r2) >= low32(r0));
    deduce!(473 deducing_bounds_from_non_const_23(r0, r2 = u64::from(4_u32)):
        if low32(r0) > 4, subtract if low32(r2) < low32(r0));
    deduce!(494 deducing_bounds_from_non_const_24(r0, r2 = u64::from(4_u32)):
        if low32(r0) >= 4, subtract if low32(r2) <= low32(r0));
    deduce!(515 deducing_bounds_from_non_const_25(r0, r2 = u64::from(3_u32)):
        if low32(r0) < 4, subtract if low32(r2) == low32(r0));
    deduce!(536 deducing_bounds_from_non_const_26(r0, r2 = u64::from(4_u32)):
        if low32(r0).cast_signed() < 4,
        subtract if low32(r2).cast_signed() > low32(r0).cast_signed());
    deduce!(557 deducing_bounds_from_non_const_27(r0, r2 = u64::from(3_u32)):
        if low32(r0).cast_signed() < 4,
        subtract if low32(r2).cast_signed() >= low32(r0).cast_signed());
    deduce!(578 deducing_bounds_from_non_const_28(r0, r2 = u64::from(5_u32)):
        if low32(r0).cast_signed() > 4,
        subtract if low32(r2).cast_signed() < low32(r0).cast_signed());
    deduce!(599 deducing_bounds_from_non_const_29(r0, r2 = u64::from(4_u32)):
        if low32(r0).cast_signed() >= 4,
        subtract if low32(r2).cast_signed() <= low32(r0).cast_signed());
    deduce!(620 deducing_bounds_from_non_const_30(r0, r2 = u64::from(2_u32)):
        if low32(r0) < 3, exit if low32(r2) != low32(r0));
};

/// The opening of the `progs/verifier_bounds_mix_sign_unsign.c` programs:
/// the time `bpf_ktime_get_ns` answers, spilled to `r10 - 16`, the lookup
/// of key 0 in the `map_hash_8b` map of 8-byte values, the `exit` of `r0 = 0`
/// for a missing element, and the fill of the time into `r1`; it binds the
/// value pointer `r0` and the time `r1`.
#[rustc_macro_transparency = "semiopaque"]
macro mixed_opening($time:ident, $value:ident, $r0:ident, $r1:ident) {
    let slot = $time;
    let _key: u64 = 0;
    let Some(value) = $value else {
        return 0;
    };
    let $r0 = value.as_mut_ptr();
    let $r1 = slot;
}

/// `progs/verifier_bounds_mix_sign_unsign.c:19` to `:522`, "bounds checks
/// mixing signed and unsigned, positive bounds", "bounds checks mixing
/// signed and unsigned", and "variant 2" to "variant 15"
/// (`signed_and_unsigned_positive_bounds`,
/// `checks_mixing_signed_and_unsigned`, `signed_and_unsigned_variant_2` to
/// `_15`) apart from variants 4, 6, 7 and 9: an unsigned comparison of the
/// time with 2, -1 or -6 and a signed comparison with 1 or 4 leave the
/// time below 0 on the signed side, and the value pointer moves by it
/// before the byte store (variants 2 and 3 store through the scalar `r8`
/// past the move). `__failure __msg("unbounded min value")
/// __failure_unpriv`: the kernel ends the load of each program.
const _: () = {
    #[inline(never)]
    fn signed_and_unsigned_positive_bounds(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let r2: u64 = 2;
        if r2 >= r1 {
            return 0;
        }
        if r1.cast_signed() > 4 {
            return 0;
        }
        let r0 = r0.wrapping_add(offset(r1));
        store8(r0, 0, r1);
        0
    }

    #[inline(never)]
    fn checks_mixing_signed_and_unsigned(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let r2 = i64::from(-1_i32).cast_unsigned();
        if r1 > r2 {
            return 0;
        }
        if r1.cast_signed() > 1 {
            return 0;
        }
        let r0 = r0.wrapping_add(offset(r1));
        store8(r0, 0, r1);
        0
    }

    #[inline(never)]
    fn signed_and_unsigned_variant_2(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let r2 = i64::from(-1_i32).cast_unsigned();
        if r1 > r2 {
            return 0;
        }
        let mut r8: u64 = 0;
        r8 = r8.wrapping_add(r1);
        if r8.cast_signed() > 1 {
            return 0;
        }
        let _r0 = r0.wrapping_add(offset(r8));
        let _r0: u64 = 0;
        // `*(u8 *)(r8 + 0) = r0` stores through the scalar `r8`.
        let _store = ended();
        0
    }

    #[inline(never)]
    fn signed_and_unsigned_variant_3(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let r2 = i64::from(-1_i32).cast_unsigned();
        if r1 > r2 {
            return 0;
        }
        let r8 = r1;
        if r8.cast_signed() > 1 {
            return 0;
        }
        let _r0 = r0.wrapping_add(offset(r8));
        let _r0: u64 = 0;
        // `*(u8 *)(r8 + 0) = r0` stores through the scalar `r8`.
        let _store = ended();
        0
    }

    #[inline(never)]
    fn signed_and_unsigned_variant_5(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let r2 = i64::from(-1_i32).cast_unsigned();
        if r1 > r2 {
            return 0;
        }
        if r1.cast_signed() > 1 {
            return 0;
        }
        let r0 = r0.wrapping_add(4);
        let r0 = r0.wrapping_sub(offset(r1));
        store8(r0, 0, r1);
        0
    }

    #[inline(never)]
    fn signed_and_unsigned_variant_8(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let r2 = i64::from(-1_i32).cast_unsigned();
        if r2 <= r1 {
            return 0;
        }
        if r1.cast_signed() > 1 {
            return 0;
        }
        let r0 = r0.wrapping_add(offset(r1));
        store8(r0, 0, r1);
        0
    }

    #[inline(never)]
    fn signed_and_unsigned_variant_10(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let r2 = i64::from(-1_i32).cast_unsigned();
        if r2 <= r1 {
            return 0;
        }
        if r1.cast_signed() > 1 {
            return 0;
        }
        let r0 = r0.wrapping_add(offset(r1));
        store8(r0, 0, r1);
        0
    }

    #[inline(never)]
    fn signed_and_unsigned_variant_11(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let r2 = i64::from(-1_i32).cast_unsigned();
        if r2 < r1 {
            return 0;
        }
        if r1.cast_signed() > 1 {
            return 0;
        }
        let r0 = r0.wrapping_add(offset(r1));
        store8(r0, 0, r1);
        0
    }

    #[inline(never)]
    fn signed_and_unsigned_variant_12(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let r2 = i64::from(-6_i32).cast_unsigned();
        if r2 < r1 {
            return 0;
        }
        if r1.cast_signed() > 1 {
            return 0;
        }
        let r0 = r0.wrapping_add(offset(r1));
        store8(r0, 0, r1);
        0
    }

    #[inline(never)]
    fn signed_and_unsigned_variant_13(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let r2: u64 = 2;
        if r2 >= r1 {
            return 0;
        }
        let mut r7: u64 = 1;
        if r7.cast_signed() <= 0 {
            return 0;
        }
        r7 = r7.wrapping_add(r1);
        if r7.cast_signed() > 4 {
            return 0;
        }
        let r0 = r0.wrapping_add(offset(r7));
        store8(r0, 0, r1);
        0
    }

    #[inline(never)]
    fn signed_and_unsigned_variant_14(
        mark: u32,
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        let r9 = u64::from(mark);
        mixed_opening!(time, value, r0, r1);
        let r2 = i64::from(-1_i32).cast_unsigned();
        let r8: u64 = 2;
        if r9 == 42 {
            if r1 > r2 {
                return 0;
            }
        } else if r8.cast_signed() > r1.cast_signed() {
            return 0;
        }
        if r1.cast_signed() > 1 {
            return 0;
        }
        let r0 = r0.wrapping_add(offset(r1));
        store8(r0, 0, r1);
        0
    }

    #[inline(never)]
    fn signed_and_unsigned_variant_15(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let r2 = i64::from(-6_i32).cast_unsigned();
        if r2 < r1 {
            return 0;
        }
        let r0 = r0.wrapping_add(offset(r1));
        if address(r0) <= 1 {
            return 0;
        }
        let r1: u64 = 0;
        store8(r0, 0, r1);
        0
    }

    breaks!(
        signed_and_unsigned_positive_bounds,
        checks_mixing_signed_and_unsigned,
        signed_and_unsigned_variant_2,
        signed_and_unsigned_variant_3,
        signed_and_unsigned_variant_5,
        signed_and_unsigned_variant_8,
        signed_and_unsigned_variant_10,
        signed_and_unsigned_variant_11,
        signed_and_unsigned_variant_12,
        signed_and_unsigned_variant_13,
        signed_and_unsigned_variant_14,
        signed_and_unsigned_variant_15,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds_mix_sign_unsign.c:149`, `:244` and `:310`,
/// `signed_and_unsigned_variant_4`, `signed_and_unsigned_variant_7` and
/// `signed_and_unsigned_variant_9` ("bounds checks mixing signed and
/// unsigned, variant 4", "variant 7", "variant 9"): `r1 & 1`, a time at
/// most `1024 * 1024 * 1024` and `s<= 1`, and a time below
/// `0x8000000000000000` (`-9223372036854775808ULL`) and `s<= 1` range from
/// 0 to 1, so the byte store through the moved value pointer stays inside
/// the 8-byte value. `__success __success_unpriv __retval(0)`: the kernel
/// loads each program for both loaders.
const _: () = {
    #[inline(never)]
    fn signed_and_unsigned_variant_4(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let mut r1 = r1;
        let r2: u64 = 1;
        r1 &= r2;
        if r1.cast_signed() > 1 {
            return 0;
        }
        let r0 = r0.wrapping_add(offset(r1));
        store8(r0, 0, r1);
        0
    }

    #[inline(never)]
    fn signed_and_unsigned_variant_7(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let r2: u64 = 1024 * 1024 * 1024;
        if r1 > r2 {
            return 0;
        }
        if r1.cast_signed() > 1 {
            return 0;
        }
        let r0 = r0.wrapping_add(offset(r1));
        store8(r0, 0, r1);
        0
    }

    #[inline(never)]
    fn signed_and_unsigned_variant_9(
        time: u64,
        value: Option<&mut [u8; 8]>,
    ) -> u64 {
        mixed_opening!(time, value, r0, r1);
        let r2 = (-9223372036854775808_i64).cast_unsigned();
        if r2 <= r1 {
            return 0;
        }
        if r1.cast_signed() > 1 {
            return 0;
        }
        let r0 = r0.wrapping_add(offset(r1));
        store8(r0, 0, r1);
        0
    }

    holds!(
        signed_and_unsigned_variant_4,
        signed_and_unsigned_variant_7,
        signed_and_unsigned_variant_9,
        => [LinuxSafe, XDP]
    );
};

/// `progs/verifier_bounds_mix_sign_unsign.c:214`,
/// `signed_and_unsigned_variant_6` ("bounds checks mixing signed and
/// unsigned, variant 6"): the time, at most -1 unsigned and `s<= 1`, plus 1
/// passes as the `len` of `bpf_skb_load_bytes` into the 512 frame bytes at
/// `r10 - 512`, a length whose signed range starts below 0. `__failure
/// __msg("R4 min value is negative, either use unsigned")
/// __failure_unpriv`: the kernel ends the load.
const _: () = {
    #[inline(never)]
    fn signed_and_unsigned_variant_6(context: *const u8, time: u64) -> u64 {
        let r9 = context;
        let mut frame = [0_u8; 512];
        let r10 = frame.len();
        let r0 = time;
        frame[r10 - 16..r10 - 8].copy_from_slice(&r0.to_le_bytes());
        let r1 = r9;
        let r2: u64 = 0;
        let r3 = r10 - 512;
        let mut r4 = load64(frame.as_ptr().wrapping_add(r10 - 16), 0);
        let r6 = i64::from(-1_i32).cast_unsigned();
        if r4 > r6 {
            return 0;
        }
        if r4.cast_signed() > 1 {
            return 0;
        }
        r4 = r4.wrapping_add(1);
        let _r5: u64 = 0;
        let r6: u64 = 0;
        frame[r10 - 512..r10 - 510].copy_from_slice(&low16(r6).to_le_bytes());
        let _r0 = bpf_skb_load_bytes(
            r1,
            low32(r2),
            frame.as_mut_ptr().wrapping_add(r3),
            low32(r4),
        );
        0
    }

    breaks!(signed_and_unsigned_variant_6 => [LinuxSafe, XDP]);
};

/// The setup of one register of a `prog_tests/reg_bounds.c` program
/// (`load_range_cmp_prog`): `r1 = a; r2 = b` (`w1`, `w2` for a 32-bit
/// domain) and the `exit` of `r0 = 0` where the register falls below `a`
/// or above `b` in the domain of the case.
#[rustc_macro_transparency = "semiopaque"]
macro setup {
    (u64, $r:ident, $a:expr, $b:expr) => {
        let r1: u64 = $a;
        let r2: u64 = $b;
        if $r < r1 {
            return 0;
        }
        if $r > r2 {
            return 0;
        }
    },
    (s64, $r:ident, $a:expr, $b:expr) => {
        let r1: u64 = $a;
        let r2: u64 = $b;
        if $r.cast_signed() < r1.cast_signed() {
            return 0;
        }
        if $r.cast_signed() > r2.cast_signed() {
            return 0;
        }
    },
    (u32, $r:ident, $a:expr, $b:expr) => {
        let r1 = u64::from(low32($a));
        let r2 = u64::from(low32($b));
        if low32($r) < low32(r1) {
            return 0;
        }
        if low32($r) > low32(r2) {
            return 0;
        }
    },
    (s32, $r:ident, $a:expr, $b:expr) => {
        let r1 = u64::from(low32($a));
        let r2 = u64::from(low32($b));
        if low32($r).cast_signed() < low32(r1).cast_signed() {
            return 0;
        }
        if low32($r).cast_signed() > low32(r2).cast_signed() {
            return 0;
        }
    },
}

/// A move of a `prog_tests/reg_bounds.c` program: `r6 = r0` for a 64-bit
/// domain and `w6 = w0` for a 32-bit one, as the program draws a number
/// from `bpf_get_current_pid_tgid` and as it returns `r7` (`w7`).
#[rustc_macro_transparency = "semiopaque"]
macro draw {
    (u64, $pid:ident) => {
        $pid
    },
    (s64, $pid:ident) => {
        $pid
    },
    (u32, $pid:ident) => {
        u64::from(low32($pid))
    },
    (s32, $pid:ident) => {
        u64::from(low32($pid))
    },
}

/// The comparison `if r6 <op> r7` (`w6`, `w7` for a 32-bit domain, `s` for
/// a signed one).
#[rustc_macro_transparency = "semiopaque"]
macro compare {
    (u64, $op:tt, $x:ident, $y:ident) => {
        $x $op $y
    },
    (s64, $op:tt, $x:ident, $y:ident) => {
        $x.cast_signed() $op $y.cast_signed()
    },
    (u32, $op:tt, $x:ident, $y:ident) => {
        low32($x) $op low32($y)
    },
    (s32, $op:tt, $x:ident, $y:ident) => {
        low32($x).cast_signed() $op low32($y).cast_signed()
    },
}

/// The two sides of the comparison: `call 0xDEAD` on the side the range
/// analysis of the generator rules out (the false side for `1`, the true
/// side for `0`), and two `exit` for `_`.
#[rustc_macro_transparency = "semiopaque"]
macro sides {
    (1, $taken:expr) => {
        if !($taken) {
            let _poison = ended();
        }
    },
    (0, $taken:expr) => {
        if $taken {
            let _poison = ended();
        }
    },
    (_, $taken:expr) => {
        let _taken = $taken;
    },
}

/// `prog_tests/reg_bounds.c:2221` to `:2291`, the `crafted_cases[]` of
/// `test_reg_bounds_crafted`, each run as `verify_case(x, y)` (`crafted_N`)
/// and as `verify_case(y, x)` (`crafted_N_reversed`). One body carries one
/// case group: two numbers from `bpf_get_current_pid_tgid` set up in the
/// init domain to `[x.a, x.b]` and `[y.a, y.b]`, then the six comparisons
/// `<`, `<=`, `>`, `>=`, `==`, `!=` in the condition domain, each with the
/// `call 0xDEAD` (an unknown helper, `invalid func unknown#57005`) on the
/// side the generator's range analysis (`sim_case`,
/// `reg_state_branch_taken_op`) rules out, and the return of `r7` (`w7`). Each
/// row spells one case group: its line, its name, the init domain and `x`, the
/// condition domain and `y`, then the side ruled out for each comparison.
/// `BPF_PROG_TYPE_RAW_TRACEPOINT`, `bpf_prog_load` succeeds for every
/// comparison of every case: the kernel loads each program.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro crafted($(
        $line:literal $name:ident: ($init:ident) [$xa:expr, $xb:expr]
            ($cond:ident) [$ya:expr, $yb:expr]
            => [$lt:tt, $le:tt, $gt:tt, $ge:tt, $eq:tt, $ne:tt];
    )+) {
        $(
            #[inline(never)]
            fn $name(pid_r6: u64, pid_r7: u64) -> u64 {
                let r6 = draw!($init, pid_r6);
                let r7 = draw!($init, pid_r7);
                setup!($init, r6, $xa, $xb);
                setup!($init, r7, $ya, $yb);
                sides!($lt, compare!($cond, <, r6, r7));
                sides!($le, compare!($cond, <=, r6, r7));
                sides!($gt, compare!($cond, >, r6, r7));
                sides!($ge, compare!($cond, >=, r6, r7));
                sides!($eq, compare!($cond, ==, r6, r7));
                sides!($ne, compare!($cond, !=, r6, r7));
                draw!($cond, r7)
            }

            holds!($name => [LinuxSafe, XDP]);
        )+
    }

    crafted! {
    2221 crafted_0: (u64) [0, 0xffffffff] (u64) [0, 0]
        => [0, _, _, 1, _, _];
    2221 crafted_0_reversed: (u64) [0, 0] (u64) [0, 0xffffffff]
        => [_, 1, 0, _, _, _];
    2222 crafted_1: (u64) [0, 0x80000000] (u64) [0, 0]
        => [0, _, _, 1, _, _];
    2222 crafted_1_reversed: (u64) [0, 0] (u64) [0, 0x80000000]
        => [_, 1, 0, _, _, _];
    2223 crafted_2: (u64) [0x100000000, 0x100000100] (u64) [0, 0]
        => [0, 0, 1, 1, 0, 1];
    2223 crafted_2_reversed: (u64) [0, 0] (u64) [0x100000000, 0x100000100]
        => [1, 1, 0, 0, 0, 1];
    2224 crafted_3: (u64) [0x100000000, 0x180000000] (u64) [0, 0]
        => [0, 0, 1, 1, 0, 1];
    2224 crafted_3_reversed: (u64) [0, 0] (u64) [0x100000000, 0x180000000]
        => [1, 1, 0, 0, 0, 1];
    2225 crafted_4: (u64) [0x100000000, 0x1ffffff00] (u64) [0, 0]
        => [0, 0, 1, 1, 0, 1];
    2225 crafted_4_reversed: (u64) [0, 0] (u64) [0x100000000, 0x1ffffff00]
        => [1, 1, 0, 0, 0, 1];
    2226 crafted_5: (u64) [0x100000000, 0x1ffffff01] (u64) [0, 0]
        => [0, 0, 1, 1, 0, 1];
    2226 crafted_5_reversed: (u64) [0, 0] (u64) [0x100000000, 0x1ffffff01]
        => [1, 1, 0, 0, 0, 1];
    2227 crafted_6: (u64) [0x100000000, 0x1fffffffe] (u64) [0, 0]
        => [0, 0, 1, 1, 0, 1];
    2227 crafted_6_reversed: (u64) [0, 0] (u64) [0x100000000, 0x1fffffffe]
        => [1, 1, 0, 0, 0, 1];
    2228 crafted_7: (u64) [0x100000001, 0x1000000ff] (u64) [0, 0]
        => [0, 0, 1, 1, 0, 1];
    2228 crafted_7_reversed: (u64) [0, 0] (u64) [0x100000001, 0x1000000ff]
        => [1, 1, 0, 0, 0, 1];
    2231 crafted_8: (u64) [0, 1] (u64) [1, 0x80000000]
        => [_, 1, 0, _, _, _];
    2231 crafted_8_reversed: (u64) [1, 0x80000000] (u64) [0, 1]
        => [0, _, _, 1, _, _];
    2232 crafted_9: (u64) [0, 1] (s64) [1, 0x80000000]
        => [_, 1, 0, _, _, _];
    2232 crafted_9_reversed: (u64) [1, 0x80000000] (s64) [0, 1]
        => [0, _, _, 1, _, _];
    2233 crafted_10: (u64) [0, 1] (u32) [1, 0x80000000]
        => [_, 1, 0, _, _, _];
    2233 crafted_10_reversed: (u64) [1, 0x80000000] (u32) [0, 1]
        => [0, _, _, 1, _, _];
    2234 crafted_11: (u64) [0, 1] (s32) [1, 0x80000000]
        => [_, _, _, _, _, _];
    2234 crafted_11_reversed: (u64) [1, 0x80000000] (s32) [0, 1]
        => [_, _, _, _, _, _];
    2236 crafted_12: (u64) [0, 0xffffffff00000000] (s64) [0, 0]
        => [_, _, _, _, _, _];
    2236 crafted_12_reversed: (u64) [0, 0] (s64) [0, 0xffffffff00000000]
        => [_, _, _, _, _, _];
    2237 crafted_13: (u64) [0x7fffffffffffffff, 0xffffffff00000000] (s64) [0, 0]
        => [_, _, _, _, 0, 1];
    2237 crafted_13_reversed: (u64) [0, 0] (s64) [0x7fffffffffffffff, 0xffffffff00000000]
        => [_, _, _, _, 0, 1];
    2238 crafted_14: (u64) [0x7fffffff00000001, 0xffffffff00000000] (s64) [0, 0]
        => [_, _, _, _, 0, 1];
    2238 crafted_14_reversed: (u64) [0, 0] (s64) [0x7fffffff00000001, 0xffffffff00000000]
        => [_, _, _, _, 0, 1];
    2239 crafted_15: (u64) [0, 0xffffffff] (s64) [1, 1]
        => [_, _, _, _, _, _];
    2239 crafted_15_reversed: (u64) [1, 1] (s64) [0, 0xffffffff]
        => [_, _, _, _, _, _];
    2240 crafted_16: (u64) [0, 0xffffffff] (s64) [0x7fffffff, 0x7fffffff]
        => [_, _, _, _, _, _];
    2240 crafted_16_reversed: (u64) [0x7fffffff, 0x7fffffff] (s64) [0, 0xffffffff]
        => [_, _, _, _, _, _];
    2241 crafted_17: (u64) [0xfffffffe00000001, 0xffffffff00000000] (s32) [i64::MIN.cast_unsigned(), i64::MIN.cast_unsigned()]
        => [_, _, _, _, _, _];
    2241 crafted_17_reversed: (u64) [i64::MIN.cast_unsigned(), i64::MIN.cast_unsigned()] (s32) [0xfffffffe00000001, 0xffffffff00000000]
        => [_, _, _, _, _, _];
    2242 crafted_18: (u64) [0xfffffffe00000000, u64::MAX - 1] (u32) [u64::MAX, u64::MAX]
        => [_, 1, 0, _, _, _];
    2242 crafted_18_reversed: (u64) [u64::MAX, u64::MAX] (u32) [0xfffffffe00000000, u64::MAX - 1]
        => [0, _, _, 1, _, _];
    2244 crafted_19: (u64) [0, 0x100000000] (u32) [0, 0]
        => [0, _, _, 1, _, _];
    2244 crafted_19_reversed: (u64) [0, 0] (u32) [0, 0x100000000]
        => [_, 1, 0, _, _, _];
    2245 crafted_20: (u64) [0xfffffffe, 0x300000000] (u32) [0x80000000, 0x80000000]
        => [_, _, _, _, _, _];
    2245 crafted_20_reversed: (u64) [0x80000000, 0x80000000] (u32) [0xfffffffe, 0x300000000]
        => [_, _, _, _, _, _];
    2247 crafted_21: (u64) [0, 0xffffffff00000000] (s32) [0, 0]
        => [_, _, _, _, _, _];
    2247 crafted_21_reversed: (u64) [0, 0] (s32) [0, 0xffffffff00000000]
        => [_, _, _, _, _, _];
    2251 crafted_22: (u64) [0, 0x0ffffffff] (s32) [0, 0]
        => [_, _, _, _, _, _];
    2251 crafted_22_reversed: (u64) [0, 0] (s32) [0, 0x0ffffffff]
        => [_, _, _, _, _, _];
    2252 crafted_23: (u64) [0, 0x100000000] (s32) [0, 0]
        => [_, _, _, _, _, _];
    2252 crafted_23_reversed: (u64) [0, 0] (s32) [0, 0x100000000]
        => [_, _, _, _, _, _];
    2253 crafted_24: (u64) [0, 0x100000001] (s32) [0, 0]
        => [_, _, _, _, _, _];
    2253 crafted_24_reversed: (u64) [0, 0] (s32) [0, 0x100000001]
        => [_, _, _, _, _, _];
    2254 crafted_25: (u64) [0, 0x180000000] (s32) [0, 0]
        => [_, _, _, _, _, _];
    2254 crafted_25_reversed: (u64) [0, 0] (s32) [0, 0x180000000]
        => [_, _, _, _, _, _];
    2255 crafted_26: (u64) [0, 0x17fffffff] (s32) [0, 0]
        => [_, _, _, _, _, _];
    2255 crafted_26_reversed: (u64) [0, 0] (s32) [0, 0x17fffffff]
        => [_, _, _, _, _, _];
    2256 crafted_27: (u64) [0, 0x180000001] (s32) [0, 0]
        => [_, _, _, _, _, _];
    2256 crafted_27_reversed: (u64) [0, 0] (s32) [0, 0x180000001]
        => [_, _, _, _, _, _];
    2259 crafted_28: (s64) [0xffffffffffffffff, 0] (s64) [0xffffffff00000000, 0xffffffff00000000]
        => [0, 0, 1, 1, 0, 1];
    2259 crafted_28_reversed: (s64) [0xffffffff00000000, 0xffffffff00000000] (s64) [0xffffffffffffffff, 0]
        => [1, 1, 0, 0, 0, 1];
    2261 crafted_29: (u64) [0xffffffff, 0x100000000] (u64) [0, 0]
        => [0, 0, 1, 1, 0, 1];
    2261 crafted_29_reversed: (u64) [0, 0] (u64) [0xffffffff, 0x100000000]
        => [1, 1, 0, 0, 0, 1];
    2262 crafted_30: (u64) [0xffffffff, 0x100000001] (u64) [0, 0]
        => [0, 0, 1, 1, 0, 1];
    2262 crafted_30_reversed: (u64) [0, 0] (u64) [0xffffffff, 0x100000001]
        => [1, 1, 0, 0, 0, 1];
    2267 crafted_31: (s64) [0xffffffff00000001, 0] (u64) [0xffffffff00000000, 0xffffffff00000000]
        => [_, _, _, _, 0, 1];
    2267 crafted_31_reversed: (s64) [0xffffffff00000000, 0xffffffff00000000] (u64) [0xffffffff00000001, 0]
        => [_, _, _, _, 0, 1];
    2269 crafted_32: (u32) [1, u64::from(u32::MAX)] (u32) [0, 0]
        => [0, 0, 1, 1, 0, 1];
    2269 crafted_32_reversed: (u32) [0, 0] (u32) [1, u64::from(u32::MAX)]
        => [1, 1, 0, 0, 0, 1];
    2271 crafted_33: (u32) [0, u64::from(u32::MAX)] (s32) [u64::from(u32::MAX), u64::from(u32::MAX)]
        => [_, _, _, _, _, _];
    2271 crafted_33_reversed: (u32) [u64::from(u32::MAX), u64::from(u32::MAX)] (s32) [0, u64::from(u32::MAX)]
        => [_, _, _, _, _, _];
    2273 crafted_34: (s32) [u64::from(i32::MIN.cast_unsigned()), u64::from(i32::MIN.cast_unsigned())] (u64) [u64::from((-255_i32).cast_unsigned()), 0]
        => [_, _, _, _, 0, 1];
    2273 crafted_34_reversed: (s32) [u64::from((-255_i32).cast_unsigned()), 0] (u64) [u64::from(i32::MIN.cast_unsigned()), u64::from(i32::MIN.cast_unsigned())]
        => [_, _, _, _, 0, 1];
    2274 crafted_35: (s32) [u64::from(i32::MIN.cast_unsigned()), u64::from((-255_i32).cast_unsigned())] (s64) [u64::from((-2_i32).cast_unsigned()), 0]
        => [_, _, _, _, 0, 1];
    2274 crafted_35_reversed: (s32) [u64::from((-2_i32).cast_unsigned()), 0] (s64) [u64::from(i32::MIN.cast_unsigned()), u64::from((-255_i32).cast_unsigned())]
        => [_, _, _, _, 0, 1];
    2275 crafted_36: (s32) [0, 1] (s64) [u64::from(i32::MIN.cast_unsigned()), u64::from(i32::MIN.cast_unsigned())]
        => [1, 1, 0, 0, 0, 1];
    2275 crafted_36_reversed: (s32) [u64::from(i32::MIN.cast_unsigned()), u64::from(i32::MIN.cast_unsigned())] (s64) [0, 1]
        => [0, 0, 1, 1, 0, 1];
    2276 crafted_37: (s32) [u64::from(i32::MIN.cast_unsigned()), u64::from(i32::MIN.cast_unsigned())] (u32) [u64::from(i32::MIN.cast_unsigned()), u64::from(i32::MIN.cast_unsigned())]
        => [0, 1, 0, 1, 1, 0];
    2276 crafted_37_reversed: (s32) [u64::from(i32::MIN.cast_unsigned()), u64::from(i32::MIN.cast_unsigned())] (u32) [u64::from(i32::MIN.cast_unsigned()), u64::from(i32::MIN.cast_unsigned())]
        => [0, 1, 0, 1, 1, 0];
    2279 crafted_38: (u64) [0, u64::MAX] (u64) [u64::MAX, u64::MAX]
        => [_, 1, 0, _, _, _];
    2279 crafted_38_reversed: (u64) [u64::MAX, u64::MAX] (u64) [0, u64::MAX]
        => [0, _, _, 1, _, _];
    2280 crafted_39: (u64) [0, u64::MAX] (u64) [0, 0]
        => [0, _, _, 1, _, _];
    2280 crafted_39_reversed: (u64) [0, 0] (u64) [0, u64::MAX]
        => [_, 1, 0, _, _, _];
    2281 crafted_40: (s64) [i64::MIN.cast_unsigned(), 0] (u64) [i64::MIN.cast_unsigned(), i64::MIN.cast_unsigned()]
        => [_, _, _, _, _, _];
    2281 crafted_40_reversed: (s64) [i64::MIN.cast_unsigned(), i64::MIN.cast_unsigned()] (u64) [i64::MIN.cast_unsigned(), 0]
        => [_, _, _, _, _, _];
    2282 crafted_41: (s64) [i64::MIN.cast_unsigned(), 0] (u64) [0, 0]
        => [0, _, _, 1, _, _];
    2282 crafted_41_reversed: (s64) [0, 0] (u64) [i64::MIN.cast_unsigned(), 0]
        => [_, 1, 0, _, _, _];
    2283 crafted_42: (s64) [i64::MIN.cast_unsigned(), i64::MAX.cast_unsigned()] (u64) [i64::MAX.cast_unsigned(), i64::MAX.cast_unsigned()]
        => [_, _, _, _, _, _];
    2283 crafted_42_reversed: (s64) [i64::MAX.cast_unsigned(), i64::MAX.cast_unsigned()] (u64) [i64::MIN.cast_unsigned(), i64::MAX.cast_unsigned()]
        => [_, _, _, _, _, _];
    2284 crafted_43: (u32) [0, u64::from(u32::MAX)] (u32) [0, 0]
        => [0, _, _, 1, _, _];
    2284 crafted_43_reversed: (u32) [0, 0] (u32) [0, u64::from(u32::MAX)]
        => [_, 1, 0, _, _, _];
    2285 crafted_44: (u32) [0, u64::from(u32::MAX)] (u32) [u64::from(u32::MAX), u64::from(u32::MAX)]
        => [_, 1, 0, _, _, _];
    2285 crafted_44_reversed: (u32) [u64::from(u32::MAX), u64::from(u32::MAX)] (u32) [0, u64::from(u32::MAX)]
        => [0, _, _, 1, _, _];
    2286 crafted_45: (s32) [u64::from(i32::MIN.cast_unsigned()), 0] (u32) [0, 0]
        => [0, _, _, 1, _, _];
    2286 crafted_45_reversed: (s32) [0, 0] (u32) [u64::from(i32::MIN.cast_unsigned()), 0]
        => [_, 1, 0, _, _, _];
    2287 crafted_46: (s32) [u64::from(i32::MIN.cast_unsigned()), 0] (u32) [u64::from(i32::MIN.cast_unsigned()), u64::from(i32::MIN.cast_unsigned())]
        => [_, _, _, _, _, _];
    2287 crafted_46_reversed: (s32) [u64::from(i32::MIN.cast_unsigned()), u64::from(i32::MIN.cast_unsigned())] (u32) [u64::from(i32::MIN.cast_unsigned()), 0]
        => [_, _, _, _, _, _];
    2288 crafted_47: (s32) [u64::from(i32::MIN.cast_unsigned()), u64::from(i32::MAX.cast_unsigned())] (u32) [u64::from(i32::MAX.cast_unsigned()), u64::from(i32::MAX.cast_unsigned())]
        => [_, _, _, _, _, _];
    2288 crafted_47_reversed: (s32) [u64::from(i32::MAX.cast_unsigned()), u64::from(i32::MAX.cast_unsigned())] (u32) [u64::from(i32::MIN.cast_unsigned()), u64::from(i32::MAX.cast_unsigned())]
        => [_, _, _, _, _, _];
    2289 crafted_48: (s64) [0x0, 0x1f] (u32) [0xffffffff80000000, 0x000000007fffffff]
        => [_, _, _, _, _, _];
    2289 crafted_48_reversed: (s64) [0xffffffff80000000, 0x000000007fffffff] (u32) [0x0, 0x1f]
        => [_, _, _, _, _, _];
    2290 crafted_49: (s64) [0x0, 0x1f] (u32) [0xffffffffffff8000, 0x0000000000007fff]
        => [_, _, _, _, _, _];
    2290 crafted_49_reversed: (s64) [0xffffffffffff8000, 0x0000000000007fff] (u32) [0x0, 0x1f]
        => [_, _, _, _, _, _];
    2291 crafted_50: (s64) [0x0, 0x1f] (u32) [0xffffffffffffff80, 0x000000000000007f]
        => [_, _, _, _, _, _];
    2291 crafted_50_reversed: (s64) [0xffffffffffffff80, 0x000000000000007f] (u32) [0x0, 0x1f]
        => [_, _, _, _, _, _];
    }
};
