//! The low functions of this set: every `extern "polyasm" fn` of the
//! namespace [`NAMESPACE`](crate::consts::NAMESPACE) and the bodies it
//! runs.

use ::core::str::FromStr;
#[cfg(not(bootstrap))]
use ::core::{ptr, slice};
#[cfg(not(bootstrap))]
use ::polyasm_plugin_vector as vector;

/// One function of this set.
#[derive(Copy, Debug)]
#[derive_const(Clone, PartialEq, Eq)]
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
    Fetch,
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
            Self::Fetch => (1, 0),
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
            "fetch" => Ok(Self::Fetch),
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
// RNGD: the transfer engines: DMA_W commands (opcode 22) whose direct
// descriptors carry the bytes from the source region to the destination region
// of card memory in one phase, the Wait (opcode 17) closing them.
// Expected: bytes equal.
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
// RNGD: the transfer engines in two phases of DMA_W descriptors (opcode 22):
// the source into a stage region, the stage region into the destination, so the
// regions are free to overlap; the Wait (opcode 17) closes each phase.
// Expected: bytes equal.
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
// RNGD: the transfer engines: DMA_W descriptors (opcode 22) from one pattern
// block whose loop axes read at stride 0 over the destination region.
// Expected: bytes equal.
#[::core::polyasm::extension(memory, fill)]
pub unsafe extern "polyasm" fn __fill(to: *mut u8, value: u8, length: usize) {
    // SAFETY: forwarded from the caller.
    unsafe { ptr::write_bytes(to, value, length) }
}

/// Answers zero where the `length` bytes from `a` on match those from `b` on,
/// zero bytes at once, and otherwise the first byte of `a` that differs less
/// the byte of `b` at its place, through [`self::differ`].
///
/// # Safety
///
/// `a` and `b` each name `length` bytes the call reads.
#[cfg(not(bootstrap))]
// RNGD: this body on the host: the answer of one ordering costs less there than
// one card call.
// Expected: the ordering of this body.
#[::core::polyasm::extension(memory, compare)]
pub unsafe extern "polyasm" fn __compare(
    a: *const u8,
    b: *const u8,
    length: usize,
) -> i32 {
    if length == 0 {
        return 0;
    }
    // SAFETY: forwarded from the caller.
    let (a, b) = unsafe {
        (
            slice::from_raw_parts(a, length),
            slice::from_raw_parts(b, length),
        )
    };
    self::differ(a, b).map_or(0, |at| i32::from(a[at]) - i32::from(b[at]))
}

/// Answers the offset of the first byte of `haystack` that holds `byte`.
#[cfg(not(bootstrap))]
// RNGD: this body on the host: one position costs less there than one card
// call.
// Expected: the position of this body.
#[::core::polyasm::extension(memory, find)]
pub extern "polyasm" fn __find(haystack: &[u8], byte: u8) -> Option<usize> {
    self::first(haystack, |run| {
        vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
            run, byte,
        )
    })
}

/// Answers the offset of the last byte of `haystack` that holds `byte`.
#[cfg(not(bootstrap))]
// RNGD: this body on the host: one position costs less there than one card
// call.
// Expected: the position of this body.
#[::core::polyasm::extension(memory, find_last)]
pub extern "polyasm" fn __find_last(
    haystack: &[u8],
    byte: u8,
) -> Option<usize> {
    self::last(haystack, |run| {
        vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
            run, byte,
        )
    })
}

/// Answers the offset of the first byte of `haystack` that holds `first` or
/// `second`.
#[cfg(not(bootstrap))]
// RNGD: this body on the host: one position costs less there than one card
// call.
// Expected: the position of this body.
#[::core::polyasm::extension(memory, find_two)]
pub extern "polyasm" fn __find_two(
    haystack: &[u8],
    first: u8,
    second: u8,
) -> Option<usize> {
    self::first(haystack, |run| {
        vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
            run, first,
        ) | vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
            run, second,
        )
    })
}

/// Answers the offset of the last byte of `haystack` that holds `first` or
/// `second`.
#[cfg(not(bootstrap))]
// RNGD: this body on the host: one position costs less there than one card
// call.
// Expected: the position of this body.
#[::core::polyasm::extension(memory, find_last_two)]
pub extern "polyasm" fn __find_last_two(
    haystack: &[u8],
    first: u8,
    second: u8,
) -> Option<usize> {
    self::last(haystack, |run| {
        vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
            run, first,
        ) | vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
            run, second,
        )
    })
}

/// Answers the offset of the first byte of `haystack` that holds `first`,
/// `second` or `third`.
#[cfg(not(bootstrap))]
// RNGD: this body on the host: one position costs less there than one card
// call.
// Expected: the position of this body.
#[::core::polyasm::extension(memory, find_three)]
pub extern "polyasm" fn __find_three(
    haystack: &[u8],
    first: u8,
    second: u8,
    third: u8,
) -> Option<usize> {
    self::first(haystack, |run| {
        vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
            run, first,
        ) | vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
            run, second,
        ) | vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
            run, third,
        )
    })
}

/// Answers the offset of the last byte of `haystack` that holds `first`,
/// `second` or `third`.
#[cfg(not(bootstrap))]
// RNGD: this body on the host: one position costs less there than one card
// call.
// Expected: the position of this body.
#[::core::polyasm::extension(memory, find_last_three)]
pub extern "polyasm" fn __find_last_three(
    haystack: &[u8],
    first: u8,
    second: u8,
    third: u8,
) -> Option<usize> {
    self::last(haystack, |run| {
        vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
            run, first,
        ) | vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
            run, second,
        ) | vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
            run, third,
        )
    })
}

/// Answers the offset of the first run of bytes of `haystack` that holds
/// `needle`, zero for an empty needle, through [`self::search`]: a needle of
/// four to eight bytes compares each place through [`self::edges`], every
/// other needle in [`self::other`].
#[cfg(not(bootstrap))]
// RNGD: this body on the host: one position costs less there than one card
// call.
// Expected: the position of this body.
#[::core::polyasm::extension(memory, find_substring)]
pub extern "polyasm" fn __find_substring(
    haystack: &[u8],
    needle: &[u8],
) -> Option<usize> {
    if (4..=8).contains(&needle.len()) {
        return self::search(haystack, needle, self::edges);
    }
    self::other(haystack, needle)
}

/// Answers the offset of the first run of bytes of `haystack` that holds
/// `needle` through [`self::search`], each place compared through
/// [`self::differ`], in a function of its own, so the shorter path of
/// [`__find_substring`] holds its callers alone.
#[cfg(not(bootstrap))]
#[inline(never)]
fn other(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    self::search(haystack, needle, |a, b| self::differ(a, b).is_none())
}

/// Answers the offset of the first run of bytes of `haystack` that holds
/// `needle`, zero for an empty needle: the places whose byte matches the
/// first byte of the needle and whose byte at the length of the needle less
/// one matches its last byte, in runs of [`crate::consts::RUN`] places taken at
/// each place of the loop from the slices of the first and of the last bytes,
/// the rest after them, each such place compared through `same`, each run
/// fetching the line [`crate::consts::AHEAD`] bytes past it through [`__fetch`]
/// in a haystack of [`crate::consts::FETCHED`] bytes or more.
#[cfg(not(bootstrap))]
#[inline(always)]
fn search(
    haystack: &[u8],
    needle: &[u8],
    same: impl Fn(&[u8], &[u8]) -> bool,
) -> Option<usize> {
    let (Some(&head), Some(&end)) = (needle.first(), needle.last()) else {
        return Some(0);
    };
    let count = haystack.len().checked_sub(needle.len())? + 1;
    let (starts, ends) = (&haystack[..count], &haystack[needle.len() - 1..]);
    let far = haystack.len() >= crate::consts::FETCHED;
    let mut at = 0;
    let run = |at: usize| {
        let x = starts.get(at..)?.first_chunk::<{ crate::consts::RUN }>()?;
        Some((x, ends.get(at..)?.first_chunk::<{ crate::consts::RUN }>()?))
    };
    let matched = |at: usize, mut bits: u64| {
        while bits != 0 {
            let place = at + self::low(bits);
            // SAFETY: `place` is below `count`, so the bytes from `place` on
            // hold the length of `needle` inside `haystack`.
            let bytes = place..place + needle.len();
            let bytes = unsafe { haystack.get_unchecked(bytes) };
            if same(bytes, needle) {
                return Some(place);
            }
            bits &= bits - 1;
        }
        None
    };
    while let Some((x, y)) = run(at) {
        if far {
            self::__fetch(x.as_ptr().wrapping_add(crate::consts::AHEAD));
        }
        let bits =
            vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
                x.as_slice(),
                head,
            ) & vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
                y.as_slice(),
                end,
            );
        if bits != 0
            && let Some(place) = matched(at, bits)
        {
            return Some(place);
        }
        at += crate::consts::RUN;
    }
    let (rest, tail) = (starts.get(at..)?, ends.get(at..)?);
    let bits = vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
        rest, head,
    )
        & vector::ValueMask::<{ vector::Name::I8x64EqMask }>::value_mask(
            tail, end,
        );
    matched(at, bits)
}

/// Answers the offset of the first byte of `bytes` whose bit the mask of its
/// run answers: the runs of [`crate::consts::RUN`] bytes from the first byte
/// on, then the bytes past the last of them.
#[cfg(not(bootstrap))]
#[inline(always)]
fn first(bytes: &[u8], mask: impl Fn(&[u8]) -> u64) -> Option<usize> {
    let (runs, rest) = bytes.as_chunks::<{ crate::consts::RUN }>();
    let mut at = 0;
    for run in runs {
        let bits = mask(run);
        if bits != 0 {
            return Some(at + self::low(bits));
        }
        at += crate::consts::RUN;
    }
    let bits = mask(rest);
    (bits != 0).then(|| at + self::low(bits))
}

/// Answers the offset of the last byte of `bytes` whose bit the mask of its
/// run answers: the runs of [`crate::consts::RUN`] bytes from the last byte
/// back, then the bytes before the first of them.
#[cfg(not(bootstrap))]
#[inline(always)]
fn last(bytes: &[u8], mask: impl Fn(&[u8]) -> u64) -> Option<usize> {
    let (rest, runs) = bytes.as_rchunks::<{ crate::consts::RUN }>();
    let mut at = bytes.len();
    for run in runs.iter().rev() {
        at -= crate::consts::RUN;
        let bits = mask(run);
        if bits != 0 {
            return Some(at + self::high(bits));
        }
    }
    let bits = mask(rest);
    (bits != 0).then(|| self::high(bits))
}

/// Answers the offset of the first byte of `a` that differs from the byte of
/// `b` at its place, `a` and `b` of one length: the runs of
/// [`crate::consts::RUN`] bytes from the first byte on, then the bytes past the
/// last of them.
#[cfg(not(bootstrap))]
#[inline(always)]
fn differ(a: &[u8], b: &[u8]) -> Option<usize> {
    let (runs, rest) = a.as_chunks::<{ crate::consts::RUN }>();
    let (others, tail) = b.as_chunks::<{ crate::consts::RUN }>();
    let mut at = 0;
    for (x, y) in runs.iter().zip(others) {
        let bits = vector::PairMask::<{ vector::Name::I8x64NeMask }>::pair_mask(
            x.as_slice(),
            y.as_slice(),
        );
        if bits != 0 {
            return Some(at + self::low(bits));
        }
        at += crate::consts::RUN;
    }
    let bits = vector::PairMask::<{ vector::Name::I8x64NeMask }>::pair_mask(
        rest, tail,
    );
    (bits != 0).then(|| at + self::low(bits))
}

/// Answers whether `a` and `b`, of one length from four to eight bytes, hold
/// the same bytes, over their first and their last four bytes.
#[cfg(not(bootstrap))]
#[inline(always)]
fn edges(a: &[u8], b: &[u8]) -> bool {
    a.first_chunk::<4>() == b.first_chunk::<4>()
        && a.last_chunk::<4>() == b.last_chunk::<4>()
}

/// Answers the place of the lowest bit of one of `bits`.
#[cfg(not(bootstrap))]
#[inline(always)]
fn low(bits: u64) -> usize {
    usize::try_from(bits.trailing_zeros()).unwrap_or(crate::consts::RUN)
}

/// Answers the place of the highest bit of one of `bits`.
#[cfg(not(bootstrap))]
#[inline(always)]
fn high(bits: u64) -> usize {
    let place = u64::BITS - 1 - bits.leading_zeros();
    usize::try_from(place).unwrap_or(crate::consts::RUN)
}

/// Fetches the line of the cache that holds the byte at `at` ahead of the
/// reads of the caller: a hint whose fallback reads and writes nothing.
#[cfg(not(bootstrap))]
// RNGD: no card command: card memory holds no cache line of the host.
// Expected: nothing read or written.
#[::core::polyasm::extension(memory, fetch)]
pub extern "polyasm" fn __fetch(at: *const u8) {
    let _ = at;
}
