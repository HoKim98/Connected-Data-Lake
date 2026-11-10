//! The memory extension instruction set of PolyASM: the copy of regions of
//! bytes apart and of regions free to overlap, the fill and the comparison of
//! regions, and the searches of a haystack for one byte, for any of two or
//! three bytes and for a substring.
//!
//! Each function is an `extern "polyasm" fn` of the namespace
//! [`consts::NAMESPACE`] whose body, in the core instructions, is its fallback:
//! a machine spells each function it accelerates with an engine of its own and
//! every other one through that body. A search answers the offset of the first
//! match from the front of its haystack, and a search from the end the offset
//! of the last one. A machine that accelerates this set spells an engine for
//! every [`Name`].

#![no_std]

pub mod consts;

use ::core::str::FromStr;
#[cfg(not(bootstrap))]
use ::core::{ptr, slice};

/// One function of this set.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Name {
    Copy,
    CopyWithin,
    Fill,
    Compare,
    Find,
    FindLast,
    FindTwo,
    FindLastTwo,
    FindThree,
    FindLastThree,
    FindSubstring,
}

impl Name {
    /// Answers the count of the parameters and of the results of the record
    /// of the function on a PolyASM target: one word for each pointer, each
    /// byte and each count, two for each slice and two for an `Option`.
    #[must_use]
    pub const fn shape(self) -> (usize, usize) {
        match self {
            Self::Copy | Self::CopyWithin | Self::Fill => (3, 0),
            Self::Compare => (3, 1),
            Self::Find | Self::FindLast => (3, 2),
            Self::FindTwo | Self::FindLastTwo | Self::FindSubstring => (4, 2),
            Self::FindThree | Self::FindLastThree => (5, 2),
        }
    }
}

/// Answers the function of each name.
impl FromStr for Name {
    type Err = ();

    fn from_str(name: &str) -> Result<Self, ()> {
        match name {
            "copy" => Ok(Self::Copy),
            "copy_within" => Ok(Self::CopyWithin),
            "fill" => Ok(Self::Fill),
            "compare" => Ok(Self::Compare),
            "find" => Ok(Self::Find),
            "find_last" => Ok(Self::FindLast),
            "find_two" => Ok(Self::FindTwo),
            "find_last_two" => Ok(Self::FindLastTwo),
            "find_three" => Ok(Self::FindThree),
            "find_last_three" => Ok(Self::FindLastThree),
            "find_substring" => Ok(Self::FindSubstring),
            _ => Err(()),
        }
    }
}

/// Copies the `length` bytes from `from` on to `to`, two regions apart.
///
/// # Safety
///
/// `from` names `length` bytes the call reads and `to` names `length` bytes
/// apart from them the call writes.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(memory, copy)]
pub unsafe extern "polyasm" fn __copy(
    to: *mut u8,
    from: *const u8,
    length: usize,
) {
    // SAFETY: forwarded from the caller.
    unsafe { ptr::copy_nonoverlapping(from, to, length) }
}

/// Copies the `length` bytes from `from` on to `to`, the two regions free to
/// overlap.
///
/// # Safety
///
/// `from` names `length` bytes the call reads and `to` names `length` bytes
/// the call writes.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(memory, copy_within)]
pub unsafe extern "polyasm" fn __copy_within(
    to: *mut u8,
    from: *const u8,
    length: usize,
) {
    // SAFETY: forwarded from the caller.
    unsafe { ptr::copy(from, to, length) }
}

/// Writes `value` into the `length` bytes from `to` on.
///
/// # Safety
///
/// `to` names `length` bytes the call writes.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(memory, fill)]
pub unsafe extern "polyasm" fn __fill(to: *mut u8, value: u8, length: usize) {
    // SAFETY: forwarded from the caller.
    unsafe { ptr::write_bytes(to, value, length) }
}

/// Answers zero where the `length` bytes from `a` on match those from `b` on,
/// and otherwise the first byte of `a` that differs less the byte of `b` at
/// its place.
///
/// # Safety
///
/// `a` and `b` each name `length` bytes the call reads.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(memory, compare)]
pub unsafe extern "polyasm" fn __compare(
    a: *const u8,
    b: *const u8,
    length: usize,
) -> i32 {
    // SAFETY: forwarded from the caller.
    let (a, b) = unsafe {
        (
            slice::from_raw_parts(a, length),
            slice::from_raw_parts(b, length),
        )
    };
    let mut pairs = a.iter().zip(b);
    let differ = pairs.find(|(x, y)| x != y);
    differ.map_or(0, |(&x, &y)| i32::from(x) - i32::from(y))
}

/// Answers the offset of the first byte of `haystack` that holds `byte`.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(memory, find)]
pub extern "polyasm" fn __find(haystack: &[u8], byte: u8) -> Option<usize> {
    haystack.iter().position(|&each| each == byte)
}

/// Answers the offset of the last byte of `haystack` that holds `byte`.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(memory, find_last)]
pub extern "polyasm" fn __find_last(
    haystack: &[u8],
    byte: u8,
) -> Option<usize> {
    haystack.iter().rposition(|&each| each == byte)
}

/// Answers the offset of the first byte of `haystack` that holds `first` or
/// `second`.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(memory, find_two)]
pub extern "polyasm" fn __find_two(
    haystack: &[u8],
    first: u8,
    second: u8,
) -> Option<usize> {
    haystack
        .iter()
        .position(|&each| each == first || each == second)
}

/// Answers the offset of the last byte of `haystack` that holds `first` or
/// `second`.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(memory, find_last_two)]
pub extern "polyasm" fn __find_last_two(
    haystack: &[u8],
    first: u8,
    second: u8,
) -> Option<usize> {
    haystack
        .iter()
        .rposition(|&each| each == first || each == second)
}

/// Answers the offset of the first byte of `haystack` that holds `first`,
/// `second` or `third`.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(memory, find_three)]
pub extern "polyasm" fn __find_three(
    haystack: &[u8],
    first: u8,
    second: u8,
    third: u8,
) -> Option<usize> {
    let bytes = [first, second, third];
    haystack.iter().position(|each| bytes.contains(each))
}

/// Answers the offset of the last byte of `haystack` that holds `first`,
/// `second` or `third`.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(memory, find_last_three)]
pub extern "polyasm" fn __find_last_three(
    haystack: &[u8],
    first: u8,
    second: u8,
    third: u8,
) -> Option<usize> {
    let bytes = [first, second, third];
    haystack.iter().rposition(|each| bytes.contains(each))
}

/// Answers the offset of the first run of bytes of `haystack` that holds
/// `needle`, zero for an empty needle.
#[cfg(not(bootstrap))]
#[::core::polyasm::extension(memory, find_substring)]
pub extern "polyasm" fn __find_substring(
    haystack: &[u8],
    needle: &[u8],
) -> Option<usize> {
    let last = haystack.len().checked_sub(needle.len())?;
    (0..=last).find(|&at| haystack[at..].starts_with(needle))
}
