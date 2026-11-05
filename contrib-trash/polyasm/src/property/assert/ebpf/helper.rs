use core::{mem::MaybeUninit, ptr};

use super::*;

/// `progs/verifier_helper_value_access.c:679` to `:973`, a 1-byte store of
/// 0 at `value + word`, `word` the first 4 bytes of the value (the first 8
/// for the two `bad access` programs of the signed checks), on the side of
/// a bounds check ("helper access to map: bounds check using <, good
/// access" to "bounds check using s<=, bad access"): on the side `word <
/// 32` and on the side `word >= 32`; on the side `word <= 32` and on the
/// side `word > 32`; on the side `word s< 32` past `word s>= 0`, past `word
/// s>= -3` (twice), on the side `word s<= 32` past `word s> 0`, past `word
/// s> -3` (twice). Each returns 0. `__success`, `__failure __msg("R1
/// unbounded memory access")`, `__success`, `__failure __msg("R1 unbounded
/// memory access")`, `__success` (twice), `__failure __msg("R1 min value is
/// negative")`, `__success` (twice) and `__failure __msg("R1 min value is
/// negative")`: the kernel loads six programs and ends the load of four.
const _: () = {
    #[inline(never)]
    fn bounds_check_using_good_access_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0);
        if r3 < 32 {
            store8(r1.wrapping_add(offset(r3)), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn bounds_check_using_bad_access_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0);
        if r3 >= 32 {
            store8(r1.wrapping_add(offset(r3)), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn bounds_check_using_good_access_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0);
        if r3 <= 32 {
            store8(r1.wrapping_add(offset(r3)), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn bounds_check_using_bad_access_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0);
        if r3 > 32 {
            store8(r1.wrapping_add(offset(r3)), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn check_using_s_good_access_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0).cast_signed();
        if r3 < 32 && r3 >= 0 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn using_s_good_access_2_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0).cast_signed();
        if r3 < 32 && r3 >= -3 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn check_using_s_bad_access_1(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load64(r1, 0).cast_signed();
        if r3 < 32 && r3 >= -3 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn check_using_s_good_access_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0).cast_signed();
        if r3 <= 32 && r3 > 0 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn using_s_good_access_2_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load32(r1, 0).cast_signed();
        if r3 <= 32 && r3 > -3 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    #[inline(never)]
    fn check_using_s_bad_access_2(value: Option<&mut [u8; 48]>) -> u64 {
        let _key: u64 = 0;
        let Some(r0) = value else {
            return 0;
        };
        let r1 = r0.as_mut_ptr();
        let r3 = load64(r1, 0).cast_signed();
        if r3 <= 32 && r3 > -3 {
            store8(r1.wrapping_offset(r3 as isize), 0, 0);
        }
        0
    }

    holds!(
        bounds_check_using_good_access_1,
        bounds_check_using_good_access_2,
        check_using_s_good_access_1,
        using_s_good_access_2_1,
        check_using_s_good_access_2,
        using_s_good_access_2_2     => [LinuxSafe, XDP]
    );
    breaks!(
        bounds_check_using_bad_access_1,
        bounds_check_using_bad_access_2,
        check_using_s_bad_access_1,
        check_using_s_bad_access_2     => [LinuxSafe, XDP]
    );
};

/// Packet operations from `progs/fib_lookup.c`, `xdp_count`: compare the
/// ends of the 14-byte Ethernet and 20-byte IPv4 headers, read the Ethernet
/// protocol at byte 12 and IP protocol at byte 23, and increment `delivered`
/// for IPv4 TCP frames. Every path returns 1. The positive keeps both pointer
/// comparisons and checks the slice lengths before reading; the wrap
/// companion retains the original pointer-only guards.
const _: () = {
    #[inline(never)]
    fn xdp_count(packet: &[u8], delivered: &mut i32) -> u64 {
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        if data.wrapping_add(14) > data_end
            || packet.len() < 14
            || load16(data, 12) != u64::from(0x0800_u16.swap_bytes())
        {
            return 1;
        }
        let iph = data.wrapping_add(14);
        if iph.wrapping_add(20) > data_end
            || packet.len() < 34
            || load8(iph, 9) != 6
        {
            return 1;
        }
        *delivered = delivered.wrapping_add(1);
        1
    }

    #[inline(never)]
    fn xdp_count_wrap(packet: &[u8], delivered: &mut i32) -> u64 {
        let range = packet.as_ptr_range();
        let data = range.start;
        let data_end = range.end;
        if data.wrapping_add(14) > data_end
            || load16(data, 12) != u64::from(0x0800_u16.swap_bytes())
        {
            return 1;
        }
        let iph = data.wrapping_add(14);
        if iph.wrapping_add(20) > data_end || load8(iph, 9) != 6 {
            return 1;
        }
        *delivered = delivered.wrapping_add(1);
        1
    }
    holds!(xdp_count      => [LinuxSafe, XDP]);
    breaks!(xdp_count_wrap => [LinuxSafe, XDP]);
};

/// Scalar and memory operations from `progs/netns_cookie_prog.c:34`,
/// `prog_tests/netns_cookie.c`.
const _: () = {
    #[inline(never)]
    fn copy_two_scalar_values(
        output_first: &mut i32,
        output_second: &mut i32,
        scalars: &mut &[u64],
    ) -> u64 {
        *output_first = low32(next_scalar(scalars)).cast_signed();
        *output_second = low32(next_scalar(scalars)).cast_signed();
        0
    }

    #[inline(never)]
    fn copy_two_scalar_values_return_one(
        output_first: &mut i32,
        output_second: &mut i32,
        scalars: &mut &[u64],
    ) -> u64 {
        *output_first = low32(next_scalar(scalars)).cast_signed();
        *output_second = low32(next_scalar(scalars)).cast_signed();
        bounded(1, 0, 1)
    }

    holds!(
        copy_two_scalar_values,
        copy_two_scalar_values_return_one     => [LinuxSafe, XDP]
    );
};

/// Pure scalar, memory and local-call operations from
/// `progs/strncmp_bench.c:8`.
const _: () = {
    use core::sync::atomic::{AtomicI64, Ordering::Relaxed};

    const CMP_STR_LEN: u32 = 32;

    static TARGET: [u8; 4096] = {
        let mut target = [b'1'; 4096];
        target[4095] = 0;
        target
    };

    #[inline(always)]
    fn local_strncmp(s1: &[u8; 4096], sz: u32, s2: &[u8; 4096]) -> i32 {
        let mut ret: i32 = 0;
        let mut i: u32 = 0;
        while i < sz {
            let index = offset(u64::from(i));
            ret = i32::from(s1[index]).wrapping_sub(i32::from(s2[index]));
            if ret != 0 || s1[index] == 0 {
                break;
            }
            i += 1;
        }
        ret
    }

    #[inline(always)]
    fn add_one(hits: &mut i64) {
        // SAFETY: the atomic adds to the 8 bytes of the global.
        unsafe { AtomicI64::from_ptr(ptr::from_mut(hits)) }
            .fetch_add(1, Relaxed);
    }

    #[inline(never)]
    fn strncmp_no_helper(str: &[u8; 4096], hits: &mut i64) -> u64 {
        if local_strncmp(str, CMP_STR_LEN + 1, &TARGET) < 0 {
            add_one(hits);
        }
        0
    }

    holds!(strncmp_no_helper      => [LinuxSafe, XDP]);
};
/// Byte packing and XOR-42 byte updates from uBPF `helpers/call.data`
/// and `helpers/call-memfrob.data`, expressed as local integer and memory
/// operations.
const _: () = {
    #[inline(never)]
    fn call() -> u64 {
        let r1: u64 = 1;
        let r2: u64 = 2;
        let r3: u64 = 3;
        let r4: u64 = 4;
        let r5: u64 = 5;
        (u64::from(low8(r1)) << 32)
            | (u64::from(low8(r2)) << 24)
            | (u64::from(low8(r3)) << 16)
            | (u64::from(low8(r4)) << 8)
            | u64::from(low8(r5))
    }

    #[inline(never)]
    fn call_memfrob(mem: &mut [u8; 8]) -> u64 {
        let r6 = mem.as_mut_ptr();
        let mut r1 = r6;
        r1 = r1.wrapping_add(2);
        let r2: u64 = 4;
        let mut index = 0_u64;
        while index < r2 {
            let byte = r1.wrapping_add(offset(index));
            store8(byte, 0, load8(byte, 0) ^ 42);
            index = index.wrapping_add(1);
        }
        let mut r0 = load64(r6, 0);
        r0 = r0.swap_bytes();
        r0
    }

    holds!(call, call_memfrob => [EBPF]);
};
