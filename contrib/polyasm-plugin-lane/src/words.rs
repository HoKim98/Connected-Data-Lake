//! The runs over 32-bit integer words: their bit-wise logic, their shifts
//! and their wrapping sums and products.

use crate::intrinsics;

/// The runs over 32-bit integer words: their bit-wise logic, their shifts
/// and their wrapping sums and products.
pub trait Words: Sized {
    /// Writes `a & b` into each element of `y`.
    fn and(a: &[Self], b: &[Self], y: &mut [Self]);

    /// Writes `a | b` into each element of `y`.
    fn or(a: &[Self], b: &[Self], y: &mut [Self]);

    /// Writes `a ^ b` into each element of `y`.
    fn xor(a: &[Self], b: &[Self], y: &mut [Self]);

    /// Writes `a << shift` into each element of `y`.
    fn shl(a: &[Self], shift: u32, y: &mut [Self]);

    /// Writes `a >> shift` into each element of `y`: zero filled for an
    /// unsigned word, sign filled for a signed one.
    fn shr(a: &[Self], shift: u32, y: &mut [Self]);

    /// Writes `a + b`, wrapping, into each element of `y`.
    fn add(a: &[Self], b: &[Self], y: &mut [Self]);

    /// Writes `a · b`, wrapping, into each element of `y`.
    fn mul(a: &[Self], b: &[Self], y: &mut [Self]);
}

/// Answers the words of `a` as unsigned words: the same bits, the same
/// count.
#[inline(always)]
fn unsigned(a: &[i32]) -> &[u32] {
    // SAFETY: `i32` and `u32` share their size, their alignment and every
    // bit pattern.
    unsafe { ::core::slice::from_raw_parts(a.as_ptr().cast::<u32>(), a.len()) }
}

/// Answers the words of `a` as unsigned words to write: the same bits, the
/// same count.
#[inline(always)]
fn unsigned_mut(a: &mut [i32]) -> &mut [u32] {
    // SAFETY: as for `unsigned`, the borrow of `a` held for the answer.
    unsafe {
        ::core::slice::from_raw_parts_mut(a.as_mut_ptr().cast::<u32>(), a.len())
    }
}

/// Answers the words of `a` as signed words: the same bits, the same count.
#[inline(always)]
fn signed(a: &[u32]) -> &[i32] {
    // SAFETY: `u32` and `i32` share their size, their alignment and every
    // bit pattern.
    unsafe { ::core::slice::from_raw_parts(a.as_ptr().cast::<i32>(), a.len()) }
}

/// Answers the words of `a` as signed words to write: the same bits, the
/// same count.
#[inline(always)]
fn signed_mut(a: &mut [u32]) -> &mut [i32] {
    // SAFETY: as for `signed`, the borrow of `a` held for the answer.
    unsafe {
        ::core::slice::from_raw_parts_mut(a.as_mut_ptr().cast::<i32>(), a.len())
    }
}

#[cfg(not(bootstrap))]
impl Words for u32 {
    #[inline(always)]
    fn and(a: &[u32], b: &[u32], y: &mut [u32]) {
        intrinsics::__and_u32(a, b, y)
    }

    #[inline(always)]
    fn or(a: &[u32], b: &[u32], y: &mut [u32]) {
        intrinsics::__or_u32(a, b, y)
    }

    #[inline(always)]
    fn xor(a: &[u32], b: &[u32], y: &mut [u32]) {
        intrinsics::__xor_u32(a, b, y)
    }

    #[inline(always)]
    fn shl(a: &[u32], shift: u32, y: &mut [u32]) {
        intrinsics::__shl_u32(a, shift, y)
    }

    #[inline(always)]
    fn shr(a: &[u32], shift: u32, y: &mut [u32]) {
        intrinsics::__shr_u32(a, shift, y)
    }

    #[inline(always)]
    fn add(a: &[u32], b: &[u32], y: &mut [u32]) {
        intrinsics::__add_i32(
            self::signed(a),
            self::signed(b),
            self::signed_mut(y),
        )
    }

    #[inline(always)]
    fn mul(a: &[u32], b: &[u32], y: &mut [u32]) {
        intrinsics::__mul_i32(
            self::signed(a),
            self::signed(b),
            self::signed_mut(y),
        )
    }
}

#[cfg(not(bootstrap))]
impl Words for i32 {
    #[inline(always)]
    fn and(a: &[i32], b: &[i32], y: &mut [i32]) {
        intrinsics::__and_u32(
            self::unsigned(a),
            self::unsigned(b),
            self::unsigned_mut(y),
        )
    }

    #[inline(always)]
    fn or(a: &[i32], b: &[i32], y: &mut [i32]) {
        intrinsics::__or_u32(
            self::unsigned(a),
            self::unsigned(b),
            self::unsigned_mut(y),
        )
    }

    #[inline(always)]
    fn xor(a: &[i32], b: &[i32], y: &mut [i32]) {
        intrinsics::__xor_u32(
            self::unsigned(a),
            self::unsigned(b),
            self::unsigned_mut(y),
        )
    }

    #[inline(always)]
    fn shl(a: &[i32], shift: u32, y: &mut [i32]) {
        intrinsics::__shl_u32(self::unsigned(a), shift, self::unsigned_mut(y))
    }

    #[inline(always)]
    fn shr(a: &[i32], shift: u32, y: &mut [i32]) {
        intrinsics::__shr_i32(a, shift, y)
    }

    #[inline(always)]
    fn add(a: &[i32], b: &[i32], y: &mut [i32]) {
        intrinsics::__add_i32(a, b, y)
    }

    #[inline(always)]
    fn mul(a: &[i32], b: &[i32], y: &mut [i32]) {
        intrinsics::__mul_i32(a, b, y)
    }
}
