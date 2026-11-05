//! One element read and written exactly as the reference bodies read and
//! write it, for every byte-aligned encoding.

use ::wasm_direct_core::math::kernel::{
    code, e4m3_to_single, half_to_single, single_to_brain, single_to_e4m3,
    single_to_e5m2, single_to_half,
};
use std::prelude::rust_2024::*;

use crate::kernels::view::View;

/// The bytes one element of a byte-aligned encoding spans.
#[inline(always)]
pub(crate) const fn size(code: u64) -> usize {
    match code {
        code::F64 | code::I64 => 8,
        code::F32 | code::I32 => 4,
        code::BF16 | code::F16 | code::I16 => 2,
        _ => 1,
    }
}

#[inline(always)]
unsafe fn bytes<const N: usize>(base: *const u8, offset: isize) -> [u8; N] {
    unsafe {
        ::core::ptr::read_unaligned(base.offset(offset).cast::<[u8; N]>())
    }
}

#[inline(always)]
unsafe fn put<const N: usize>(base: *mut u8, offset: isize, value: [u8; N]) {
    unsafe {
        ::core::ptr::write_unaligned(
            base.offset(offset).cast::<[u8; N]>(),
            value,
        )
    }
}

/// Reads one binary32, bfloat16 or binary16 element as binary32.
#[inline(always)]
pub(crate) unsafe fn get32(code: u64, base: *const u8, offset: isize) -> f32 {
    unsafe {
        match code {
            code::F32 => f32::from_le_bytes(bytes::<4>(base, offset * 4)),
            code::BF16 => f32::from_bits(
                u32::from(u16::from_le_bytes(bytes::<2>(base, offset * 2)))
                    << 16,
            ),
            _ => {
                half_to_single(u16::from_le_bytes(bytes::<2>(base, offset * 2)))
            }
        }
    }
}

/// Writes one binary32 value into a binary32, bfloat16 or binary16 element.
#[inline(always)]
pub(crate) unsafe fn put32(
    code: u64,
    base: *mut u8,
    offset: isize,
    value: f32,
) {
    unsafe {
        match code {
            code::F32 => put(base, offset * 4, value.to_le_bytes()),
            code::BF16 => {
                put(base, offset * 2, single_to_brain(value).to_le_bytes())
            }
            _ => put(base, offset * 2, single_to_half(value).to_le_bytes()),
        }
    }
}

/// Reads one element of a byte-aligned encoding as the reference decodes it.
#[inline(always)]
pub(crate) unsafe fn get(code: u64, base: *const u8, offset: isize) -> f64 {
    unsafe {
        match code {
            code::F32 => {
                f64::from(f32::from_le_bytes(bytes::<4>(base, offset * 4)))
            }
            code::F64 => f64::from_le_bytes(bytes::<8>(base, offset * 8)),
            code::BF16 => f64::from(f32::from_bits(
                u32::from(u16::from_le_bytes(bytes::<2>(base, offset * 2)))
                    << 16,
            )),
            code::F16 => f64::from(half_to_single(u16::from_le_bytes(
                bytes::<2>(base, offset * 2),
            ))),
            code::F8E4M3 => {
                f64::from(e4m3_to_single(bytes::<1>(base, offset)[0]))
            }
            code::F8E5M2 => f64::from(half_to_single(
                u16::from(bytes::<1>(base, offset)[0]) << 8,
            )),
            code::I8 => f64::from(i8::from_le_bytes(bytes::<1>(base, offset))),
            code::U8 => f64::from(bytes::<1>(base, offset)[0]),
            code::I16 => {
                f64::from(i16::from_le_bytes(bytes::<2>(base, offset * 2)))
            }
            code::I32 => {
                f64::from(i32::from_le_bytes(bytes::<4>(base, offset * 4)))
            }
            code::I64 => {
                i64::from_le_bytes(bytes::<8>(base, offset * 8)) as f64
            }
            code::BOOL8 => {
                f64::from(u8::from(bytes::<1>(base, offset)[0] != 0))
            }
            _ => f64::NAN,
        }
    }
}

/// Reads one integer element exactly, and a float element truncated.
#[inline(always)]
pub(crate) unsafe fn get_integer(
    code: u64,
    base: *const u8,
    offset: isize,
) -> i64 {
    unsafe {
        match code {
            code::I8 => i64::from(i8::from_le_bytes(bytes::<1>(base, offset))),
            code::U8 | code::BOOL8 => i64::from(bytes::<1>(base, offset)[0]),
            code::I16 => {
                i64::from(i16::from_le_bytes(bytes::<2>(base, offset * 2)))
            }
            code::I32 => {
                i64::from(i32::from_le_bytes(bytes::<4>(base, offset * 4)))
            }
            code::I64 => i64::from_le_bytes(bytes::<8>(base, offset * 8)),
            code => get(code, base, offset) as i64,
        }
    }
}

/// Writes one value into a byte-aligned element, rounding as the operand
/// states, exactly as the reference encodes it.
#[inline(always)]
pub(crate) unsafe fn set(view: &View, offset: isize, value: f64) {
    let base = view.base;
    unsafe {
        match view.code {
            code::F32 => put(base, offset * 4, (value as f32).to_le_bytes()),
            code::F64 => put(base, offset * 8, value.to_le_bytes()),
            code::BF16 => put(
                base,
                offset * 2,
                single_to_brain(value as f32).to_le_bytes(),
            ),
            code::F16 => put(
                base,
                offset * 2,
                single_to_half(value as f32).to_le_bytes(),
            ),
            code::F8E4M3 => put(base, offset, [single_to_e4m3(value as f32)]),
            code::F8E5M2 => put(base, offset, [single_to_e5m2(value as f32)]),
            code::BOOL8 => put(base, offset, [u8::from(value != 0.0)]),
            _ => {
                let whole = if view.toward_zero {
                    value.trunc()
                } else {
                    value.round_ties_even()
                };
                set_integer(view, offset, whole as i64);
            }
        }
    }
}

/// Writes one integer into a byte-aligned element, wrapping to its width.
#[inline(always)]
pub(crate) unsafe fn set_integer(view: &View, offset: isize, value: i64) {
    let base = view.base;
    unsafe {
        match view.code {
            code::I8 | code::U8 => put(base, offset, [value as u8]),
            code::BOOL8 => put(base, offset, [u8::from(value != 0)]),
            code::I16 => put(base, offset * 2, (value as i16).to_le_bytes()),
            code::I32 => put(base, offset * 4, (value as i32).to_le_bytes()),
            code::I64 => put(base, offset * 8, value.to_le_bytes()),
            _ => set(view, offset, value as f64),
        }
    }
}

/// Copies one element's bytes.
#[inline(always)]
pub(crate) unsafe fn copy(from: *const u8, into: *mut u8, size: usize) {
    unsafe { ::core::ptr::copy(from, into, size) }
}
