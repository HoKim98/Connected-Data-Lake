use core::{mem::MaybeUninit, ops::Range};

use super::*;
/// A signed half-open range preserves the lower and upper integer boundaries.
#[rustc_macro_transparency = "semiopaque"]
macro bpf_for($i:ident in $start:expr, $end:expr => $body:block) {{
    let mut numbers: core::ops::Range<i32> = $start..$end;
    while let Some($i) = numbers.next() {
        $body
    }
}}

/// `err = err ?: value`: `err` where it holds nonzero, `value` otherwise.
#[inline(always)]
fn or_else(err: i32, value: impl FnOnce() -> i32) -> i32 {
    if err != 0 { err } else { value() }
}

/// Borrow the requested region and record the result of the real bounds check.
#[inline(always)]
fn borrowed_view<'a>(
    bytes: &'a mut [u8],
    range: Range<usize>,
    err: &mut i32,
) -> Option<&'a mut [u8]> {
    match bytes.get_mut(range) {
        Some(view) => {
            *err = 0;
            Some(view)
        }
        None => {
            *err = -7;
            None
        }
    }
}

/// Fill exactly the selected bytes after checking addition and both endpoints.
#[inline(always)]
fn fill_range(
    bytes: &mut [u8],
    offset: usize,
    length: usize,
    value: u8,
) -> i32 {
    let Some(end) = offset.checked_add(length) else {
        return -7;
    };
    let Some(region) = bytes.get_mut(offset..end) else {
        return -7;
    };
    region.fill(value);
    0
}

/// Pure borrowed-memory operations from progs/dynptr_success.c.
/// Comparison spans retain the full original allocation; fills use each
/// selected view.
const _: () = {
    #[inline(always)]
    fn at(i: i32) -> isize {
        isize::try_from(i).unwrap_or(isize::MAX)
    }

    #[inline(always)]
    fn bpf_memcmp(a: *const u8, b: *const u8, size: u32) -> i32 {
        let mut ret = 0;
        bpf_for!(i in 0, size.cast_signed() => {
            let ai = low8(load8(a, at(i))).cast_signed();
            let bi = low8(load8(b, at(i))).cast_signed();
            if ai != bi {
                ret = if ai < bi { -1 } else { 1 };
                break;
            }
        });
        ret
    }

    #[inline(never)]
    fn test_dynptr_memset_zero(
        memset_zero_data: &mut [u8; 18],
        err: &mut i32,
    ) -> u64 {
        let data_sz: u32 = 18;
        let zeroes = [0_u8; 32];
        let Some(view) =
            borrowed_view(memset_zero_data, 0..data_sz as usize, err)
        else {
            return 0;
        };
        *err = or_else(*err, || fill_range(view, 0, data_sz as usize, 0));
        *err = or_else(*err, || {
            bpf_memcmp(zeroes.as_ptr(), memset_zero_data.as_ptr(), data_sz)
        });
        0
    }

    #[inline(never)]
    fn test_dynptr_memset_notzero(
        memset_notzero_data: &mut [u8; 23],
        err: &mut i32,
    ) -> u64 {
        let data_sz: u32 = 23;
        let mut expected = MaybeUninit::<[u8; 32]>::uninit();
        let expected = expected.as_mut_ptr().cast::<u8>();
        let mut i: isize = 0;
        while i < 23 {
            store8(expected, i, 42);
            i += 1;
        }
        let Some(view) =
            borrowed_view(memset_notzero_data, 0..data_sz as usize, err)
        else {
            return 0;
        };
        *err = or_else(*err, || fill_range(view, 0, data_sz as usize, 42));
        *err = or_else(*err, || {
            bpf_memcmp(expected, memset_notzero_data.as_ptr(), data_sz)
        });
        0
    }

    #[inline(never)]
    fn test_dynptr_memset_zero_offset(
        memset_zero_offset_data: &mut [u8; 28],
        err: &mut i32,
    ) -> u64 {
        let expected = *b"data to \0\0\0\0eroed partially\0";
        let data_sz: u32 = 28;
        let Some(view) =
            borrowed_view(memset_zero_offset_data, 0..data_sz as usize, err)
        else {
            return 0;
        };
        *err = or_else(*err, || fill_range(view, 8, 4, 0));
        *err = or_else(*err, || {
            bpf_memcmp(
                expected.as_ptr(),
                memset_zero_offset_data.as_ptr(),
                data_sz,
            )
        });
        0
    }

    #[inline(never)]
    fn test_dynptr_memset_zero_adjusted(
        memset_zero_adjusted_data: &mut [u8; 28],
        err: &mut i32,
    ) -> u64 {
        let expected = *b"data\0\0\0\0be zeroed partially\0";
        let data_sz: u32 = 28;
        let Some(view) =
            borrowed_view(memset_zero_adjusted_data, 0..data_sz as usize, err)
        else {
            return 0;
        };
        let Some(view) = borrowed_view(view, 4..8, err) else {
            return 0;
        };
        *err = or_else(*err, || {
            let view_len = view.len();
            fill_range(view, 0, view_len, 0)
        });
        *err = or_else(*err, || {
            bpf_memcmp(
                expected.as_ptr(),
                memset_zero_adjusted_data.as_ptr(),
                data_sz,
            )
        });
        0
    }

    #[inline(never)]
    fn test_dynptr_memset_overflow(
        memset_overflow_data: &mut [u8; 21],
        err: &mut i32,
    ) -> u64 {
        let data_sz: u32 = 21;
        let Some(view) =
            borrowed_view(memset_overflow_data, 0..data_sz as usize, err)
        else {
            return 0;
        };
        let ret = fill_range(view, 0, (data_sz + 1) as usize, 0);
        if ret != -7 {
            *err = 1;
        }
        0
    }

    #[inline(never)]
    fn test_dynptr_memset_overflow_offset(
        memset_overflow_data: &mut [u8; 21],
        err: &mut i32,
    ) -> u64 {
        let data_sz: u32 = 21;
        let Some(view) =
            borrowed_view(memset_overflow_data, 0..data_sz as usize, err)
        else {
            return 0;
        };
        let ret = fill_range(view, 1, data_sz as usize, 0);
        if ret != -7 {
            *err = 1;
        }
        0
    }

    holds!(test_dynptr_memset_zero, test_dynptr_memset_notzero, test_dynptr_memset_zero_offset, test_dynptr_memset_zero_adjusted, test_dynptr_memset_overflow, test_dynptr_memset_overflow_offset => [LinuxSafe, XDP]);
};
