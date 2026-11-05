use core::{polyasm::ebpf::execute_with, ptr};

use super::*;

/// `progs/exceptions_assert.c:13` to `:59`: seventeen signed comparisons
/// over an independent i64 input. Each successful comparison leads to an
/// eight-byte load through the scalar's full 64-bit address bits. Failed
/// comparisons return the default exception result 0.
const _: () = {
    #[rustc_macro_transparency = "semiopaque"]
    macro check_assert($($name:ident: |$num:ident| $cond:expr;)+) {
        $(
            #[inline(never)]
            fn $name(
                $num: i64,) -> u64 {
                if !($cond) {
                    return 0;
                }
                execute_with::<0, 2, 0>(
                    &[0x0000_0000_0000_0079, 0x0000_0000_0000_0095],
                    $num.cast_unsigned(),
                    &[],
                )
            }
        )+

        breaks!($($name,)+ => [LinuxSafe, XDP]);
    }

    check_assert!(
        check_assert_eq_int_min: |num| num == i64::from(i32::MIN);
        check_assert_eq_int_max: |num| num == i64::from(i32::MAX);
        check_assert_eq_zero: |num| num == 0;
        check_assert_eq_llong_min: |num| num == i64::MIN;
        check_assert_eq_llong_max: |num| num == i64::MAX;
        check_assert_lt_pos: |num| num < i64::from(i32::MAX);
        check_assert_lt_zero: |num| num < 0;
        check_assert_lt_neg: |num| num < i64::from(i32::MIN);
        check_assert_le_pos: |num| num <= i64::from(i32::MAX);
        check_assert_le_zero: |num| num <= 0;
        check_assert_le_neg: |num| num <= i64::from(i32::MIN);
        check_assert_gt_pos: |num| num > i64::from(i32::MAX);
        check_assert_gt_zero: |num| num > 0;
        check_assert_gt_neg: |num| num > i64::from(i32::MIN);
        check_assert_ge_pos: |num| num >= i64::from(i32::MAX);
        check_assert_ge_zero: |num| num >= 0;
        check_assert_ge_neg: |num| num >= i64::from(i32::MIN);
    );
};

/// `progs/exceptions_assert.c:76` to `:125`: the first 32-bit value
/// of a supplied 192-byte allocation is bounded by [4096, 8192] or
/// [4096, 4096] before the byte load at that displacement. The packet
/// case compares `data + 64 <= data_end` before reading `data[128]`.
/// Failed comparisons return the default exception result 0.
const _: () = {
    #[inline(never)]
    fn check_assert_range_u64(context: &[u64; 24]) -> u64 {
        let num = load32(core::ptr::from_ref(context).cast::<u8>(), 0);
        if !(num >= 4096) {
            return 0;
        }
        if !(num <= 8192) {
            return 0;
        }
        load8(
            core::ptr::from_ref(context)
                .cast::<u8>()
                .wrapping_add(offset(num)),
            0,
        )
    }

    #[inline(never)]
    fn check_assert_single_range_u64(context: &[u64; 24]) -> u64 {
        let num = load32(core::ptr::from_ref(context).cast::<u8>(), 0);
        if !(num >= 4096) {
            return 0;
        }
        if !(num <= 4096) {
            return 0;
        }
        load8(
            core::ptr::from_ref(context)
                .cast::<u8>()
                .wrapping_add(offset(num)),
            0,
        )
    }

    #[inline(never)]
    fn check_assert_generic(packet: &[u8]) -> u64 {
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        if !(data.wrapping_add(64) <= data_end) {
            return 0;
        }
        load8(data, 128)
    }

    breaks!(
        check_assert_range_u64,
        check_assert_single_range_u64,
        check_assert_generic     => [LinuxSafe, XDP]
    );
};
