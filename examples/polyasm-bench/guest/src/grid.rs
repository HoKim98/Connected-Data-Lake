//! The grid works: each kernel of the scenario lists over its sizes from the
//! empty one to past the last-level cache, from a 64-byte boundary and one
//! element past it, once and a thousand times in a row.
//!
//! Each size and seed arrives at run time through [`arrive`], each input
//! lives in a block the first run of its work builds from the seed, and each
//! work answers its result to the benchmarker, so every engine computes the
//! whole work over the same values. The thousand runs of a pure kernel chain
//! through their results, so each run reads what the run before it answered.

use alloc::{boxed::Box, vec};
use core::{
    hint::black_box,
    mem::MaybeUninit,
    ptr, slice,
    sync::atomic::{AtomicPtr, Ordering},
};

use regex::bytes::Regex;
use wasm_direct_core::{
    export,
    math::{
        cipher, matrix, memory,
        vector::{Name, Summed},
    },
    result::Result,
};

use crate::consts::{
    ALIGN, DOT_LEFT_PERIOD, DOT_RIGHT_PERIOD, GATHER_MULTIPLIER, GATHER_OFFSET,
    GATHER_START, GATHER_STRIDE, HAYSTACK_LINE, PATTERN, REPEAT, SEED,
};

/// The word every arriving value joins.
static ZERO: usize = 0;

/// The blocks of one grid work, built at its first run.
struct Row([AtomicPtr<u8>; 2]);

impl Row {
    /// A row whose blocks the first run builds.
    const fn new() -> Self {
        Self([const { AtomicPtr::new(ptr::null_mut()) }; 2])
    }

    /// Answers the start of block `at` of this row: a 64-byte boundary with
    /// `count` elements and `ALIGN` more past it, element `i` from the
    /// boundary being `value(i)`.
    fn block<T: Copy + Default>(
        &self,
        at: usize,
        count: usize,
        value: impl Fn(usize) -> T,
    ) -> *mut T {
        let mut start = self.0[at].load(Ordering::Relaxed).cast::<T>();
        if start.is_null() {
            let mut values = vec![T::default(); count + 2 * ALIGN];
            let skip = values.as_ptr().align_offset(ALIGN);
            for (index, slot) in values[skip..].iter_mut().enumerate() {
                *slot = value(index);
            }
            start = Box::leak(values.into_boxed_slice())[skip..].as_mut_ptr();
            self.0[at].store(start.cast(), Ordering::Relaxed);
        }
        start
    }
}

/// Answers `count` elements `skew` elements past `start`.
///
/// # Safety
///
/// `start` is a block of [`Row::block`] built for at least `count`
/// elements, `skew` is at most `ALIGN`, and no other view of the block lives.
unsafe fn view<'a, T>(start: *mut T, skew: usize, count: usize) -> &'a mut [T] {
    // SAFETY: the block holds `count + ALIGN` elements from `start`.
    unsafe { slice::from_raw_parts_mut(start.add(skew), count) }
}

/// Answers `value` joined with a volatile read of a zero word, so no compile
/// step knows it.
#[inline(always)]
fn arrive(value: usize) -> usize {
    // SAFETY: `ZERO` is an initialized, aligned word for the whole run.
    value ^ unsafe { ptr::read_volatile(&raw const ZERO) }
}

/// Answers `value` as an answer word.
fn answer(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// Answers byte `i` of the byte blocks: `73 i + 29 (i >> 8) + 19`, modulo
/// 256, `i` counted from the seed.
fn byte(index: usize) -> u8 {
    let [low, high, ..] = index.wrapping_add(arrive(SEED)).to_le_bytes();
    low.wrapping_mul(73)
        .wrapping_add(high.wrapping_mul(29))
        .wrapping_add(19)
}

/// Answers `i mod period` from the seed, as binary64.
fn periodic(index: usize, period: f64) -> f64 {
    let index = u32::try_from(index.wrapping_add(arrive(SEED))).unwrap_or(0);
    f64::from(index) % period
}

/// Answers the low word of `index`.
fn word(index: usize) -> u32 {
    let [a, b, c, d, ..] = index.wrapping_add(arrive(SEED)).to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}

/// Copies `bytes` bytes `times` times from the first block to the second
/// through the copy of the memory set, `skew` bytes past their boundaries,
/// and answers the last byte copied.
fn copy(bytes: usize, skew: usize, times: usize, row: &Row) -> u64 {
    let (from, to) = (row.block(0, bytes, byte), row.block(1, bytes, |_| 0));
    // SAFETY: two blocks of this row, each built for `bytes` bytes.
    let (from, to) =
        unsafe { (view(from, skew, bytes), view(to, skew, bytes)) };
    for _ in 0..times {
        // SAFETY: two regions of `bytes` bytes each, in two blocks apart.
        unsafe {
            <u8 as memory::Memory>::copy(to.as_mut_ptr(), from.as_ptr(), bytes)
        };
    }
    to.last().copied().map_or(0, u64::from)
}

/// Compares `bytes` equal bytes of two blocks `times` times through the
/// comparison of the memory set, `skew` bytes past their boundaries, and
/// answers how many compares found them equal.
fn compare(bytes: usize, skew: usize, times: usize, row: &Row) -> u64 {
    let (left, right) = (row.block(0, bytes, byte), row.block(1, bytes, byte));
    // SAFETY: two blocks of this row, each built for `bytes` bytes.
    let (left, right) =
        unsafe { (view(left, 0, bytes + 2), view(right, 0, bytes + 2)) };
    let (mut drift, mut equal) = (0, 0);
    for _ in 0..times {
        let at = skew + drift;
        let (left, right) = (&left[at..][..bytes], &right[at..][..bytes]);
        // SAFETY: two regions of `bytes` bytes each.
        let order = unsafe {
            <u8 as memory::Memory>::compare(
                left.as_ptr(),
                right.as_ptr(),
                bytes,
            )
        };
        let same = order == 0;
        drift = usize::from(!same);
        equal += usize::from(same);
    }
    answer(equal)
}

/// Answers CRC-32/ISO-HDLC of `bytes` bytes `skew` bytes past the boundary
/// of a byte block, read `times` times in a row through the CRC-32 of the
/// cipher set.
fn crc(bytes: usize, skew: usize, times: usize, row: &Row) -> u64 {
    // SAFETY: a block of this row built for `bytes` bytes.
    let input = unsafe { view(row.block(0, bytes, byte), skew, bytes) };
    let mut crc = u32::MAX;
    for _ in 0..times {
        crc = <u32 as cipher::Crc32>::crc32(crc, input);
    }
    u64::from(!crc)
}

/// Answers the binary64 dot product of `count` elements `skew` elements
/// past the boundaries of two periodic blocks, summed `times` times in a row
/// through the dot product of the matrix set; each product and each sum is
/// exact in binary64, so the order of the sums leaves the answer as it is.
fn dot(count: usize, skew: usize, times: usize, row: &Row) -> u64 {
    let left = row.block(0, count, |i| periodic(i, DOT_LEFT_PERIOD));
    let right = row.block(1, count, |i| periodic(i, DOT_RIGHT_PERIOD));
    // SAFETY: two blocks of this row, each built for `count` elements.
    let (left, right) =
        unsafe { (view(left, skew, count), view(right, skew, count)) };
    let mut sum = 0.0;
    for _ in 0..times {
        sum += <f64 as matrix::Dot<{ ::wasm_direct_core::math::math::Tolerance::Exact }>>::dot(left, right);
    }
    sum.to_bits()
}

/// Answers the wrapping sum of `count` values gathered through the stride
/// permutation of `count`, `skew` elements past the block boundaries, summed
/// `times` times in a row through the summed gather of the math module.
fn gather(count: usize, skew: usize, times: usize, row: &Row) -> u64 {
    let values = row.block(0, count, |i| {
        word(i)
            .wrapping_mul(GATHER_MULTIPLIER)
            .wrapping_add(GATHER_OFFSET)
    });
    let indices = row.block(1, count, |i| {
        let step = u64::from(GATHER_STRIDE) * answer(i);
        let at = (step + u64::from(GATHER_START)) % answer(count.max(1));
        u32::try_from(at).unwrap_or(0)
    });
    // SAFETY: two blocks of this row, each built for `count` elements.
    let (values, indices) =
        unsafe { (view(values, skew, count), view(indices, skew, count)) };
    let mut sum = 0_u32;
    for _ in 0..times {
        sum = <u32 as Summed<{ Name::GatherSumU32 }>>::summed(
            sum, values, indices,
        );
    }
    u64::from(sum)
}

/// Allocates `SLOTS` blocks of `bytes` bytes, zeroed when `ZEROED` holds,
/// holds them all and frees them together.
fn allocate<const SLOTS: usize, const ZEROED: bool>(bytes: usize) -> u64 {
    let mut slots: [Option<Box<[MaybeUninit<u8>]>>; SLOTS] =
        [const { None }; SLOTS];
    for slot in &mut slots {
        *slot = Some(black_box(if ZEROED {
            Box::new_zeroed_slice(bytes)
        } else {
            Box::new_uninit_slice(bytes)
        }));
    }
    black_box(&slots);
    answer(bytes)
}

/// Compiles the pattern `times` times and answers its group count.
#[expect(clippy::regex_creation_in_loops, reason = "each run builds it")]
fn compile(times: usize) -> Result<u64> {
    let mut groups = 0;
    for _ in 0..times {
        groups += Regex::new(PATTERN)?.captures_len();
    }
    Ok(answer(groups))
}

/// Compiles the pattern and counts every match in `bytes` bytes of the
/// haystack, `times` times, and answers the matches found.
#[expect(clippy::regex_creation_in_loops, reason = "each run builds it")]
fn find(bytes: usize, times: usize, row: &Row) -> Result<u64> {
    let line = |i| HAYSTACK_LINE[i % HAYSTACK_LINE.len()];
    // SAFETY: a block of this row built for `bytes` bytes.
    let haystack = unsafe { view(row.block(0, bytes, line), 0, bytes) };
    let mut found = 0;
    for _ in 0..times {
        found += Regex::new(PATTERN)?.captures_iter(haystack).count();
    }
    Ok(answer(found))
}

/// Publishes the grid works of `$kernel` named `$name`: from the boundary
/// and one element past it, at every size once and at each size before the
/// semicolon a thousand times.
macro_rules! rows {
    ($kernel:ident $name:literal: $($size:literal $count:expr),+; $last:literal $most:expr) => {
        $(
            rows!(@ $kernel $name $size $count, 1, "");
            rows!(@ $kernel $name $size $count, REPEAT, "_1000_x");
        )+
        rows!(@ $kernel $name $last $most, 1, "");
    };
    (@ $kernel:ident $name:literal $size:literal $count:expr, $times:expr, $suffix:literal) => {
        #[export(namespace = "yield")]
        pub async fn ${concat($name, _aligned_, $size, $suffix)}() -> Result<u64> {
            static ROW: Row = Row::new();
            Ok($kernel(arrive($count), arrive(0), arrive($times), &ROW))
        }

        #[export(namespace = "yield")]
        pub async fn ${concat($name, _unaligned_, $size, $suffix)}() -> Result<u64> {
            static ROW: Row = Row::new();
            Ok($kernel(arrive($count), arrive(1), arrive($times), &ROW))
        }
    };
}

/// Publishes the allocation works at each size: uninitialized and zeroed,
/// once and, before the semicolon, a thousand blocks held together.
macro_rules! allocations {
    ($($size:literal $bytes:expr),+; $last:literal $most:expr) => {
        $(
            allocations!(@ $size $bytes, 1, "");
            allocations!(@ $size $bytes, 1_000, "_1000_x");
        )+
        allocations!(@ $last $most, 1, "");
    };
    (@ $size:literal $bytes:expr, $slots:expr, $suffix:literal) => {
        #[export(namespace = "yield")]
        pub async fn ${concat(malloc_, $size, _uninit, $suffix)}() -> Result<u64> {
            Ok(allocate::<$slots, false>(arrive($bytes)))
        }

        #[export(namespace = "yield")]
        pub async fn ${concat(malloc_, $size, _zeroed, $suffix)}() -> Result<u64> {
            Ok(allocate::<$slots, true>(arrive($bytes)))
        }
    };
}

/// Publishes the stage 2 works of the regular expression at each haystack
/// size, once and, before the semicolon, a thousand times.
macro_rules! finds {
    ($($size:literal $bytes:expr),+; $($last:literal $most:expr),+) => {
        $(
            finds!(@ $size $bytes, 1, "");
            finds!(@ $size $bytes, REPEAT, "_1000_x");
        )+
        $(finds!(@ $last $most, 1, "");)+
    };
    (@ $size:literal $bytes:expr, $times:expr, $suffix:literal) => {
        #[export(namespace = "yield")]
        pub async fn ${concat(regex_stage_2_, $size, $suffix)}() -> Result<u64> {
            static ROW: Row = Row::new();
            find(arrive($bytes), arrive($times), &ROW)
        }
    };
}

rows! { copy "copy":
    0 0, 1 1, 8 8, 13 13, 64 64, 100 100, 1000 1_000, "4_kib" 4_096,
    "64_kib" 65_536, "1_mib" 1_048_576; "16_mib" 16_777_216
}

rows! { compare "compare":
    0 0, 1 1, 8 8, 13 13, 64 64, 100 100, 1000 1_000, "4_kib" 4_096,
    "64_kib" 65_536, "1_mib" 1_048_576; "16_mib" 16_777_216
}

rows! { crc "crc_32":
    0 0, 1 1, 8 8, 13 13, 64 64, 100 100, 1000 1_000, "4_kib" 4_096,
    "64_kib" 65_536, "1_mib" 1_048_576; "16_mib" 16_777_216
}

rows! { dot "dot_f_64":
    0 0, 1 1, 8 8, 13 13, 64 64, 100 100, 1000 1_000, 4096 4_096,
    16384 16_384, 262144 262_144; 4194304 4_194_304
}

rows! { gather "gather_u_32":
    0 0, 1 1, 8 8, 13 13, 64 64, 100 100, 1000 1_000, 4096 4_096,
    16384 16_384, 262144 262_144; 4194304 4_194_304
}

allocations! {
    13 13, 100 100, 1000 1_000, "64_kib" 65_536, "1_mib" 1_048_576;
    "16_mib" 16_777_216
}

finds! {
    0 0, 64 64, 1000 1_000, "4_kib" 4_096;
    "64_kib" 65_536, "1_mib" 1_048_576, "16_mib" 16_777_216
}

/// Compiles the pattern a thousand times.
#[export(namespace = "yield", name = "regex-stage-1-1000-x")]
pub async fn regex_stage_1_1000_x() -> Result<u64> {
    compile(arrive(REPEAT))
}
