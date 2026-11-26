//! The functions of the memory set over bytes.

use crate::intrinsics;

/// The functions of the memory set over bytes.
pub trait Memory: Sized {
    /// Copies `length` bytes from `from` into `to`, which share no byte.
    ///
    /// # Safety
    ///
    /// `from` names `length` bytes the call reads and `to` names `length`
    /// bytes the call writes.
    unsafe fn copy(to: *mut Self, from: *const Self, length: usize);

    /// Copies `length` bytes from `from` into `to`, which may overlap.
    ///
    /// # Safety
    ///
    /// `from` names `length` bytes the call reads and `to` names `length`
    /// bytes the call writes.
    unsafe fn copy_within(to: *mut Self, from: *const Self, length: usize);

    /// Writes `value` into `length` bytes at `to`.
    ///
    /// # Safety
    ///
    /// `to` names `length` bytes the call writes.
    unsafe fn fill(to: *mut Self, value: Self, length: usize);

    /// Answers the order of the first `length` bytes at `a` and at `b`.
    ///
    /// # Safety
    ///
    /// `a` and `b` each name `length` bytes the call reads.
    unsafe fn compare(a: *const Self, b: *const Self, length: usize) -> i32;

    /// Fetches the line of the cache that holds the byte at `at`.
    fn fetch(at: *const Self);

    /// Answers the place of the first `byte` of `haystack`.
    fn find(haystack: &[Self], byte: Self) -> Option<usize>;

    /// Answers the place of the last `byte` of `haystack`.
    fn find_last(haystack: &[Self], byte: Self) -> Option<usize>;

    /// Answers the place of the first `first` or `second` of `haystack`.
    fn find_two(haystack: &[Self], first: Self, second: Self) -> Option<usize>;

    /// Answers the place of the last `first` or `second` of `haystack`.
    fn find_last_two(
        haystack: &[Self],
        first: Self,
        second: Self,
    ) -> Option<usize>;

    /// Answers the place of the first `first`, `second` or `third` of
    /// `haystack`.
    fn find_three(
        haystack: &[Self],
        first: Self,
        second: Self,
        third: Self,
    ) -> Option<usize>;

    /// Answers the place of the last `first`, `second` or `third` of
    /// `haystack`.
    fn find_last_three(
        haystack: &[Self],
        first: Self,
        second: Self,
        third: Self,
    ) -> Option<usize>;

    /// Answers the place of the first `needle` within `haystack`.
    fn find_substring(haystack: &[Self], needle: &[Self]) -> Option<usize>;
}

#[cfg(not(bootstrap))]
impl Memory for u8 {
    #[inline(always)]
    unsafe fn copy(to: *mut u8, from: *const u8, length: usize) {
        // SAFETY: forwarded from the caller.
        unsafe { intrinsics::__copy(to, from, length) }
    }

    #[inline(always)]
    unsafe fn copy_within(to: *mut u8, from: *const u8, length: usize) {
        // SAFETY: forwarded from the caller.
        unsafe { intrinsics::__copy_within(to, from, length) }
    }

    #[inline(always)]
    unsafe fn fill(to: *mut u8, value: u8, length: usize) {
        // SAFETY: forwarded from the caller.
        unsafe { intrinsics::__fill(to, value, length) }
    }

    #[inline(always)]
    unsafe fn compare(a: *const u8, b: *const u8, length: usize) -> i32 {
        // SAFETY: forwarded from the caller.
        unsafe { intrinsics::__compare(a, b, length) }
    }

    #[inline(always)]
    fn fetch(at: *const u8) {
        intrinsics::__fetch(at)
    }

    #[inline(always)]
    fn find(haystack: &[u8], byte: u8) -> Option<usize> {
        intrinsics::__find(haystack, byte)
    }

    #[inline(always)]
    fn find_last(haystack: &[u8], byte: u8) -> Option<usize> {
        intrinsics::__find_last(haystack, byte)
    }

    #[inline(always)]
    fn find_two(haystack: &[u8], first: u8, second: u8) -> Option<usize> {
        intrinsics::__find_two(haystack, first, second)
    }

    #[inline(always)]
    fn find_last_two(haystack: &[u8], first: u8, second: u8) -> Option<usize> {
        intrinsics::__find_last_two(haystack, first, second)
    }

    #[inline(always)]
    fn find_three(
        haystack: &[u8],
        first: u8,
        second: u8,
        third: u8,
    ) -> Option<usize> {
        intrinsics::__find_three(haystack, first, second, third)
    }

    #[inline(always)]
    fn find_last_three(
        haystack: &[u8],
        first: u8,
        second: u8,
        third: u8,
    ) -> Option<usize> {
        intrinsics::__find_last_three(haystack, first, second, third)
    }

    #[inline(always)]
    fn find_substring(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        intrinsics::__find_substring(haystack, needle)
    }
}
