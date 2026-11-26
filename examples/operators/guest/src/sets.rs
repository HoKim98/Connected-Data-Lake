//! The set works: every function of the cipher, math, matrix, memory and
//! vector extension instruction sets of PolyASM, called by its name, and the
//! map, zip, fold, softmax, fill, conversion, running sum and product rows of
//! the operator set, called through the operators of `wasm-direct-core`, each
//! over its operands at counts from zero to past the last-level cache, from a
//! 64-byte boundary and one lane past it, once and a thousand times in a row.
//!
//! A lane function runs once for each operand index below the count, reading
//! each operand at its index from its block and writing its answer at the
//! index into the answer block, and its work answers the bits of the last
//! answer; a slice function runs once over the slices of the count, its count
//! arriving anew at each run, and its work answers the bits of every run. The
//! blocks of one lane kind and count live in the state the first work over
//! them builds from the seed, so every engine computes the whole work over
//! the same values.

use core::{array, ptr, slice};

use wasm_direct_core::{
    export,
    math::{
        cipher,
        dense::{
            Copies, Fills, Folds, Maps, Normalizes, Operand, Products, Zips,
            consts::{
                Binary, Code, Fold, RANK, Rounding, Softmax, Status, Summation,
                Unary, Width,
            },
        },
        lane::{Scan, consts::Running},
        math, matrix, memory, vector,
    },
    result::Result,
};

use crate::consts::{
    ALIGN, ANSWER_BLOCK, GATHER_START, GATHER_STRIDE, GRID_SEED, INDEX_BLOCK,
    LANE_TURN, NEEDLE, REPEAT, SET_BLOCKS, SET_BYTES, SET_COUNTS, SET_LEVELS,
    SET_SIZES, SHUFFLE_LANES, STATE_BYTES, VECTOR_BYTES,
};
use crate::grid::{Block, Row, arrive};

/// The blocks of the works over integer lanes, one per count.
static BYTES: [Row; SET_SIZES] = [const { Row::new() }; SET_SIZES];

/// The blocks of the works over binary32 lanes, one per count.
static SINGLE: [Row; SET_SIZES] = [const { Row::new() }; SET_SIZES];

/// The blocks of the works over binary64 lanes, one per count.
static DOUBLE: [Row; SET_SIZES] = [const { Row::new() }; SET_SIZES];

/// The element of one kind of block.
trait Kind: Copy + Default + 'static {
    /// The elements of each block for one operand index.
    const UNIT: usize;

    /// Answers element `index` of block `block`.
    fn level(index: usize, block: usize) -> Self;
}

impl Kind for u8 {
    const UNIT: usize = STATE_BYTES;

    fn level(index: usize, block: usize) -> Self {
        let (low_step, high_step, offset, mask) = SET_BYTES[block];
        let [low, high, ..] =
            index.wrapping_add(arrive(GRID_SEED)).to_le_bytes();
        let byte = low.wrapping_mul(low_step);
        byte.wrapping_add(high.wrapping_mul(high_step))
            .wrapping_add(offset)
            & mask
    }
}

/// Implements [`Kind`] for each floating-point type: element `i` of a block
/// holds `(i mod period + 1)·step`.
macro_rules! kinds {
    ($($ty:ident),+) => {$(
        impl Kind for $ty {
            const UNIT: usize = VECTOR_BYTES / size_of::<$ty>();

            fn level(index: usize, block: usize) -> Self {
                let (period, step) = SET_LEVELS[block];
                let at = index.wrapping_add(arrive(GRID_SEED))
                    % usize::from(period);
                let level = u16::try_from(at + 1).unwrap_or_default();
                $ty::from(level) * $ty::from(step)
            }
        }
    )+};
}

kinds!(f32, f64);

/// The scalar of the lanes of a set function, which names the blocks of its
/// operands.
trait Lane: Sized {
    /// The element of the blocks.
    type Kind: Kind;

    /// Answers the blocks of each count.
    fn states() -> &'static [Row; SET_SIZES];
}

/// Implements [`Lane`] for each scalar over the element and the blocks of its
/// kind.
macro_rules! lanes_of {
    ($($ty:ident $kind:ident $states:ident),+) => {$(
        impl Lane for $ty {
            type Kind = $kind;

            fn states() -> &'static [Row; SET_SIZES] {
                &$states
            }
        }
    )+};
}

lanes_of!(
    i8 u8 BYTES, u8 u8 BYTES, i16 u8 BYTES, u16 u8 BYTES, i32 u8 BYTES,
    u32 u8 BYTES, i64 u8 BYTES, u64 u8 BYTES, f32 f32 SINGLE, f64 f64 DOUBLE
);

/// An answer of a set function.
trait Answer: Copy {
    /// Answers the bits of this answer as an answer word.
    fn bits(self) -> u64;
}

/// Implements [`Answer`] for each scalar through its widening to a word.
macro_rules! answers {
    ($($ty:ident $bits:expr),+) => {$(
        impl Answer for $ty {
            fn bits(self) -> u64 {
                ($bits)(self)
            }
        }
    )+};
}

answers!(
    bool u64::from, u8 u64::from, u16 u64::from, u32 u64::from,
    u64 u64::from, i8 |x| i64::from(x).cast_unsigned(),
    i16 |x| i64::from(x).cast_unsigned(), i32 |x| i64::from(x).cast_unsigned(),
    i64 i64::cast_unsigned, f32 |x: f32| u64::from(x.to_bits()),
    f64 f64::to_bits
);

impl<T: Answer, const N: usize> Answer for [T; N] {
    fn bits(self) -> u64 {
        let turn = |word: u64, x: &T| word.rotate_left(LANE_TURN) ^ x.bits();
        self.iter().fold(0, turn)
    }
}

impl Answer for Option<usize> {
    fn bits(self) -> u64 {
        self.map_or(0, |at| u64::try_from(at).map_or(u64::MAX, |at| at + 1))
    }
}

/// The blocks of the works over one lane kind and count: the operands, the
/// answers and the indices of the gathers.
struct Operands<K> {
    blocks: [Block<K>; SET_BLOCKS],
    indices: Block<u32>,
}

/// Answers the first byte of the `count` elements of `block` from its
/// boundary on, and of the `ALIGN` elements past them.
fn start<T: Copy + Default>(block: &mut Block<T>, count: usize) -> *mut u8 {
    block.view(0, count + ALIGN).as_mut_ptr().cast()
}

/// The operands of one work: the start of each block and the skew of the
/// work in bytes.
#[derive(Copy, Clone)]
struct At {
    starts: [*mut u8; SET_BLOCKS + 1],
    skew: usize,
}

impl At {
    /// Answers the operands of the lanes `S` at count `index`, one lane past
    /// the boundary where `unaligned` holds.
    fn new<S: Lane>(index: usize, unaligned: bool) -> Self {
        let count = SET_COUNTS[index];
        let level = |block| move |i| S::Kind::level(i, block);
        let gather = |i| {
            let step = u64::try_from(i).unwrap_or_default() * GATHER_STRIDE;
            let total = u64::try_from(count.max(1)).unwrap_or(u64::MAX);
            u32::try_from((step + GATHER_START) % total).unwrap_or_default()
        };
        let size = count * S::Kind::UNIT;
        let build = || Operands {
            blocks: array::from_fn(|k| Block::new(size, level(k))),
            indices: Block::new(count, gather),
        };
        // SAFETY: one work runs at a time, and its state is reached by it
        // alone.
        let state = unsafe { &mut *S::states()[index].state(build) };
        let starts = array::from_fn(|k| match state.blocks.get_mut(k) {
            Some(block) => self::start(block, size),
            None => self::start(&mut state.indices, count),
        });
        let skew = if unaligned { size_of::<S>() } else { 0 };
        Self { starts, skew }
    }

    /// Answers the operand of block `block` at index `k`.
    ///
    /// # Safety
    ///
    /// `k` stays below the count of the state, and a `T` spans at most the
    /// bytes the kind gives one index.
    unsafe fn get<T>(self, block: usize, k: usize) -> T {
        let at = self.skew + k * size_of::<T>();
        // SAFETY: forwarded from the caller.
        unsafe { ptr::read_unaligned(self.starts[block].add(at).cast()) }
    }

    /// Writes `answer` at index `k` of the answer block.
    ///
    /// # Safety
    ///
    /// As in [`At::get`].
    unsafe fn put<T>(self, k: usize, answer: T) {
        let at = self.skew + k * size_of::<T>();
        let to = self.starts[ANSWER_BLOCK];
        // SAFETY: forwarded from the caller.
        unsafe { ptr::write_unaligned(to.add(at).cast(), answer) }
    }

    /// Answers `count` elements of block `block` past the skew.
    ///
    /// # Safety
    ///
    /// The elements span at most the bytes of the state past the skew, the
    /// skew is a multiple of the alignment of `T`, and no other view of the
    /// block lives.
    unsafe fn slice<'a, T>(self, block: usize, count: usize) -> &'a mut [T] {
        let start = self.starts[block];
        // SAFETY: forwarded from the caller.
        unsafe { slice::from_raw_parts_mut(start.add(self.skew).cast(), count) }
    }
}

/// Answers the byte the searches look for, arriving at run time.
fn needle() -> u8 {
    u8::try_from(arrive(usize::from(NEEDLE))).unwrap_or_default()
}

/// Writes `call` at each index below `count` into the answer block, `times`
/// times over the operands of `S` at count `index`, and answers the bits of
/// the last answer.
fn lanes<S: Lane, R: Answer>(
    count: usize,
    index: usize,
    unaligned: bool,
    times: usize,
    call: impl Fn(At, usize) -> R,
) -> u64 {
    let at = At::new::<S>(index, unaligned);
    for _ in 0..times {
        for k in 0..count {
            // SAFETY: `k` stays below the count of the state.
            unsafe { at.put(k, call(at, k)) };
        }
    }
    // SAFETY: the last index stays below the count of the state.
    let last = |k| unsafe { at.get::<R>(ANSWER_BLOCK, k) }.bits();
    count.checked_sub(1).map_or(0, last)
}

/// Answers the bits of `call` over the operands of `S` at count `index`,
/// `times` times in a row, each run taking the count anew and the answer of
/// the run before it.
fn slices<S: Lane>(
    count: usize,
    index: usize,
    unaligned: bool,
    times: usize,
    call: impl Fn(At, usize, u64) -> u64,
) -> u64 {
    let at = At::new::<S>(index, unaligned);
    let (mut last, mut answer) = (0, 0_u64);
    for _ in 0..times {
        last = call(at, arrive(count), last);
        answer = answer.rotate_left(1) ^ last;
    }
    answer
}

/// Publishes the works of `$work` at each count and its state index, from
/// the boundary and one lane past it, once and, before the semicolon, a
/// thousand times, in a module of the works of `$work`, so the future of
/// each work takes its type within that module alone.
macro_rules! rows {
    ($work:ident: $($size:literal $count:literal $index:literal),+; $($last:literal $most:literal $top:literal),+) => {
        mod $work {
            use super::{REPEAT, Result, arrive, export};

            $(
                rows!(@ $work $size $count $index, 1, "");
                rows!(@ $work $size $count $index, REPEAT, "_1000_x");
            )+
            $(rows!(@ $work $last $most $top, 1, "");)+
        }
    };
    (@ $work:ident $size:literal $count:literal $index:literal, $times:expr, $suffix:literal) => {
        #[export(namespace = "operators")]
        pub async fn ${concat($work, _aligned_, $size, $suffix)}() -> Result<u64> {
            Ok(super::$work(arrive($count), $index, false, arrive($times)))
        }

        #[export(namespace = "operators")]
        pub async fn ${concat($work, _unaligned_, $size, $suffix)}() -> Result<u64> {
            Ok(super::$work(arrive($count), $index, true, arrive($times)))
        }
    };
}

/// Publishes the works of `$work` over counts of operands.
macro_rules! counts {
    ($work:ident) => {
        rows!($work:
            0 0 0, 1 1 1, 8 8 2, 13 13 3, 64 64 4, 100 100 5, 1000 1_000 6,
            4096 4_096 7; 16384 16_384 8, 262144 262_144 9,
            1048576 1_048_576 10);
    };
}

/// Publishes the works of `$work` over counts of bytes.
macro_rules! bytes {
    ($work:ident) => {
        rows!($work:
            0 0 0, 1 1 1, 8 8 2, 13 13 3, 64 64 4, 100 100 5, 1000 1_000 6,
            "4_kib" 4_096 7; "64_kib" 65_536 8, "1_mib" 1_048_576 9,
            "16_mib" 16_777_216 10);
    };
}

/// Publishes the works of each lane function: its shape, the scalar of its
/// lanes, its set and its name.
macro_rules! lanes {
    ($($shape:ident $lane:ident $set:ident $name:ident $call:expr;)+) => {$(
        fn ${concat($set, _, $name)}(
            count: usize,
            index: usize,
            unaligned: bool,
            times: usize,
        ) -> u64 {
            let call = lanes!(@$shape $lane $call);
            lanes::<$lane, _>(count, index, unaligned, times, call)
        }

        counts!(${concat($set, _, $name)});
    )+};
    (@unary $lane:ident $call:expr) => {
        // SAFETY: `k` stays below the count of the state.
        |at: At, k| unsafe { $call(at.get(0, k)) }
    };
    (@binary $lane:ident $call:expr) => {
        // SAFETY: `k` stays below the count of the state.
        |at: At, k| unsafe { $call(at.get(0, k), at.get(1, k)) }
    };
    (@ternary $lane:ident $call:expr) => {
        // SAFETY: `k` stays below the count of the state.
        |at: At, k| unsafe { $call(at.get(0, k), at.get(1, k), at.get(2, k)) }
    };
    (@shuffle $lane:ident $call:expr) => {
        |at: At, k| {
            // SAFETY: `k` stays below the count of the state.
            let (a, b, lanes) = unsafe { (at.get(0, k), at.get(1, k), at.get(2, k)) };
            let lanes: [u8; VECTOR_BYTES] = lanes;
            $call(a, b, lanes.map(|lane| lane & SHUFFLE_LANES))
        }
    };
    (@extract $lane:ident $call:expr) => {
        // SAFETY: `k` stays below the count of the state.
        |at: At, k| unsafe { $call(at.get(0, k), k % (VECTOR_BYTES / size_of::<$lane>())) }
    };
    (@replace $lane:ident $call:expr) => {
        |at: At, k| {
            let lane = k % (VECTOR_BYTES / size_of::<$lane>());
            // SAFETY: `k` stays below the count of the state.
            unsafe { $call(at.get(0, k), lane, at.get(1, k)) }
        }
    };
}

/// Publishes each slice work: the counts it runs at, its name, the scalar of
/// its lanes and its run over the operands, the count and the answer of the
/// run before it.
macro_rules! slices {
    ($($counts:ident $work:ident $lane:ident |$at:ident, $count:ident, $last:ident| $body:expr;)+) => {$(
        fn $work(
            count: usize,
            index: usize,
            unaligned: bool,
            times: usize,
        ) -> u64 {
            let call = |$at: At, $count: usize, $last: u64| $body;
            slices::<$lane>(count, index, unaligned, times, call)
        }

        $counts!($work);
    )+};
}

/// Publishes the map, the zip and the reduce of the vector set over each
/// floating-point type under each of their operations.
macro_rules! floats {
    ($($ty:ident $Ty:ident),+) => {$(
        floats!(@map $ty $Ty: Abs abs, Neg neg, Sqrt sqrt, Ceil ceil, Floor floor,
            Trunc trunc, Nearest nearest);
        floats!(@zip $ty $Ty: Add add, Sub sub, Mul mul, Div div, Min min, Max max,
            Copysign copysign);
    )+};
    (@map $ty:ident $Ty:ident: $($op:ident $name:ident),+) => {
        slices! {$(
            counts ${concat(vector_map_, $ty, _, $name)} $ty |at, count, _last| {
                // SAFETY: two blocks of the state, each spanning `count`
                // elements past the skew.
                let (to, from) = unsafe { (at.slice(ANSWER_BLOCK, count), at.slice(0, count)) };
                <$ty as vector::Elements<{ vector::Name::${concat(Map, $Ty, $op)} }>>::elements(to, from);
                to.last().map_or(0, |&x: &$ty| x.bits())
            };
        )+}
    };
    (@zip $ty:ident $Ty:ident: $($op:ident $name:ident),+) => {
        slices! {$(
            counts ${concat(vector_zip_, $ty, _, $name)} $ty |at, count, _last| {
                // SAFETY: three blocks of the state, each spanning `count`
                // elements past the skew.
                let (to, a, b) = unsafe {
                    (at.slice(ANSWER_BLOCK, count), at.slice(0, count), at.slice(1, count))
                };
                <$ty as vector::Pairs<{ vector::Name::${concat(Zip, $Ty, $op)} }>>::pairs(to, a, b);
                to.last().map_or(0, |&x: &$ty| x.bits())
            };
            counts ${concat(vector_reduce_, $ty, _, $name)} $ty |at, count, last| {
                // SAFETY: a block of the state spanning `count` elements past
                // the skew.
                let from = unsafe { at.slice(0, count) };
                let start = <$ty>::from_bits(last.try_into().unwrap_or_default());
                <$ty as vector::Fold<{ vector::Name::${concat(Reduce, $Ty, $op)} }>>::fold(start, from).bits()
            };
        )+}
    };
}

/// Publishes the functions of the math set over each floating-point type:
/// each element of the first block through the exponential, the sine and
/// the cosine, raised to the element of the second block, and the softmax
/// of the first block.
macro_rules! maths {
    ($($ty:ident),+) => {$(
        maths!(@each $ty: exp, sin, cos);
        slices! {
            counts ${concat(math_pow_, $ty)} $ty |at, count, _last| {
                // SAFETY: three blocks of the state, each spanning `count`
                // elements past the skew.
                let (to, a, b) = unsafe {
                    (at.slice(ANSWER_BLOCK, count), at.slice(0, count), at.slice(1, count))
                };
                for ((to, &x), &y) in to.iter_mut().zip(&*a).zip(&*b) {
                    *to = <$ty as math::Elementary<{ math::Tolerance::Exact }>>::pow(x, y);
                }
                to.last().map_or(0, |&x: &$ty| x.bits())
            };
            counts ${concat(math_softmax_, $ty)} $ty |at, count, _last| {
                // SAFETY: two blocks of the state, each spanning `count`
                // elements past the skew.
                let (to, from) = unsafe { (at.slice(ANSWER_BLOCK, count), at.slice(0, count)) };
                <$ty as math::Elementary<{ math::Tolerance::Exact }>>::softmax(to, from);
                to.last().map_or(0, |&x: &$ty| x.bits())
            };
        }
    )+};
    (@each $ty:ident: $($name:ident),+) => {
        slices! {$(
            counts ${concat(math_, $name, _, $ty)} $ty |at, count, _last| {
                // SAFETY: two blocks of the state, each spanning `count`
                // elements past the skew.
                let (to, from) = unsafe { (at.slice(ANSWER_BLOCK, count), at.slice(0, count)) };
                for (to, &x) in to.iter_mut().zip(&*from) {
                    *to = <$ty as math::Elementary<{ math::Tolerance::Exact }>>::$name(x);
                }
                to.last().map_or(0, |&x: &$ty| x.bits())
            };
        )+}
    };
}

/// Publishes the `axpy` of the matrix set over each element type with its
/// factor: the answer block, the second block at the first run of a work,
/// takes the factor times the first block at each run.
macro_rules! axpys {
    ($($ty:ident $alpha:expr),+) => {
        slices! {$(
            counts ${concat(matrix_axpy_, $ty)} $ty |at, count, last| {
                // SAFETY: three blocks of the state, each spanning `count`
                // elements past the skew.
                let (y, x, start) = unsafe {
                    (at.slice(ANSWER_BLOCK, count), at.slice(0, count), at.slice(1, count))
                };
                if last == 0 {
                    y.copy_from_slice(start);
                }
                <$ty as matrix::Axpy>::axpy($alpha, x, y);
                y.last().map_or(0, |&y: &$ty| y.bits())
            };
        )+}
    };
}

floats!(f32 F32, f64 F64);

maths!(f32, f64);

axpys!(
    i32 i32::from(u8::level(0, 1)), i64 i64::from(u8::level(0, 1)),
    f32 f32::level(0, 2), f64 f64::level(0, 2)
);

slices! {
    counts vector_gather_u32 u32 |at, count, _last| {
        // SAFETY: the answer block, the first block and the indices of the
        // state, each spanning `count` words past the skew.
        let (to, from, indices) = unsafe {
            (at.slice(ANSWER_BLOCK, count), at.slice(0, count), at.slice(INDEX_BLOCK, count))
        };
        <u32 as vector::Gather<{ vector::Name::GatherU32 }>>::gather(to, from, indices);
        to.last().map_or(0, |&x: &u32| x.bits())
    };
    bytes cipher_crc32 u8 |at, count, last| {
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        let bytes = unsafe { at.slice(0, count) };
        <u32 as cipher::Crc32>::crc32(last.try_into().unwrap_or_default(), bytes).bits()
    };
    bytes memory_copy u8 |at, count, _last| {
        // SAFETY: two blocks of the state, apart, each spanning `count` bytes
        // past the skew.
        let (to, from) = unsafe { (at.slice::<u8>(ANSWER_BLOCK, count), at.slice::<u8>(0, count)) };
        // SAFETY: as above.
        unsafe { <u8 as memory::Memory>::copy(to.as_mut_ptr(), from.as_ptr(), count) };
        to.last().map_or(0, |&x| x.bits())
    };
    bytes memory_copy_within u8 |at, count, _last| {
        // SAFETY: two blocks of the state, apart, each spanning `count` bytes
        // past the skew.
        let (to, from) = unsafe { (at.slice::<u8>(ANSWER_BLOCK, count), at.slice::<u8>(0, count)) };
        // SAFETY: as above.
        unsafe { <u8 as memory::Memory>::copy_within(to.as_mut_ptr(), from.as_ptr(), count) };
        to.last().map_or(0, |&x| x.bits())
    };
    bytes memory_fill u8 |at, count, _last| {
        // SAFETY: the answer block spans `count` bytes past the skew.
        let to = unsafe { at.slice::<u8>(ANSWER_BLOCK, count) };
        // SAFETY: as above.
        unsafe { <u8 as memory::Memory>::fill(to.as_mut_ptr(), needle(), count) };
        to.last().map_or(0, |&x| x.bits())
    };
    bytes memory_compare u8 |at, count, _last| {
        // SAFETY: two blocks of the state, each spanning `count` bytes past
        // the skew.
        let (a, b) = unsafe { (at.slice::<u8>(0, count), at.slice::<u8>(2, count)) };
        // SAFETY: as above.
        unsafe { <u8 as memory::Memory>::compare(a.as_ptr(), b.as_ptr(), count) }.bits()
    };
    bytes memory_find u8 |at, count, _last| {
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        <u8 as memory::Memory>::find(unsafe { at.slice(0, count) }, needle()).bits()
    };
    bytes memory_find_last u8 |at, count, _last| {
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        <u8 as memory::Memory>::find_last(unsafe { at.slice(0, count) }, needle()).bits()
    };
    bytes memory_find_two u8 |at, count, _last| {
        let (first, second) = (needle(), needle() ^ 1);
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        <u8 as memory::Memory>::find_two(unsafe { at.slice(0, count) }, first, second).bits()
    };
    bytes memory_find_last_two u8 |at, count, _last| {
        let (first, second) = (needle(), needle() ^ 1);
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        let haystack = unsafe { at.slice(0, count) };
        <u8 as memory::Memory>::find_last_two(haystack, first, second).bits()
    };
    bytes memory_find_three u8 |at, count, _last| {
        let (first, second, third) = (needle(), needle() ^ 1, needle() ^ 2);
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        let haystack = unsafe { at.slice(0, count) };
        <u8 as memory::Memory>::find_three(haystack, first, second, third).bits()
    };
    bytes memory_find_last_three u8 |at, count, _last| {
        let (first, second, third) = (needle(), needle() ^ 1, needle() ^ 2);
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        let haystack = unsafe { at.slice(0, count) };
        <u8 as memory::Memory>::find_last_three(haystack, first, second, third).bits()
    };
    bytes memory_find_substring u8 |at, count, _last| {
        let needle = [needle(); 2];
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        <u8 as memory::Memory>::find_substring(unsafe { at.slice(0, count) }, &needle).bits()
    };
}

/// Answers the bits of the last element of `values` once `status` reads
/// [`Status::Done`], and `u64::MAX` where the operator answered another
/// status.
fn written<T: Answer>(status: Status, values: &[T]) -> u64 {
    match status {
        Status::Done => values.last().map_or(0, |&x| x.bits()),
        _ => u64::MAX,
    }
}

/// The dense operand at `address` of `encoding` over `extents` with
/// `strides`.
fn operand(
    address: usize,
    encoding: Code,
    extents: &[usize],
    strides: &[isize],
) -> Operand {
    let mut operand = Operand {
        address: u64::try_from(address).unwrap_or_default(),
        encoding,
        rank: extents.len(),
        extents: [1; RANK],
        strides: [0; RANK],
    };
    operand.extents[..extents.len()].copy_from_slice(extents);
    operand.strides[..strides.len()].copy_from_slice(strides);
    operand
}

/// The dense binary32 row over `count` elements at `address`.
fn row(address: usize, count: usize) -> Operand {
    self::operand(address, Code::F32, &[count], &[1])
}

slices! {
    counts operator_map_unary f32 |at, count, _last| {
        // SAFETY: two blocks of the state, each spanning `count` elements
        // past the skew.
        let (to, from) = unsafe { (at.slice(ANSWER_BLOCK, count), at.slice(0, count)) };
        let y = self::row(to.as_mut_ptr().expose_provenance(), count);
        let x = self::row(from.as_ptr().expose_provenance(), count);
        self::written(Maps::<{ Unary::Silu }, { Width::Single }>::map(y, x, 0.0, 0.0), to)
    };
    counts operator_map_binary f32 |at, count, _last| {
        // SAFETY: three blocks of the state, each spanning `count` elements
        // past the skew.
        let (to, a, b) = unsafe {
            (at.slice(ANSWER_BLOCK, count), at.slice(0, count), at.slice(1, count))
        };
        let y = self::row(to.as_mut_ptr().expose_provenance(), count);
        let a = self::row(a.as_ptr().expose_provenance(), count);
        let b = self::row(b.as_ptr().expose_provenance(), count);
        let status = Zips::<{ Binary::Add }, { Width::Single }>::zip(y, a, Some(b), 0.0, 1.0);
        self::written(status, to)
    };
    counts operator_reduce f32 |at, count, _last| {
        // SAFETY: two blocks of the state, the first spanning `count`
        // elements and the answer block one past the skew.
        let (to, from) = unsafe { (at.slice(ANSWER_BLOCK, 1), at.slice(0, count)) };
        let y = self::operand(to.as_mut_ptr().expose_provenance(), Code::F32, &[1], &[0]);
        let x = self::row(from.as_ptr().expose_provenance(), count);
        self::written(Folds::<{ Fold::Sum }, { Width::Single }>::fold(y, x, 1), to)
    };
    counts operator_softmax f32 |at, count, _last| {
        // SAFETY: two blocks of the state, each spanning `count` elements
        // past the skew.
        let (to, from) = unsafe { (at.slice(ANSWER_BLOCK, count), at.slice(0, count)) };
        let y = self::row(to.as_mut_ptr().expose_provenance(), count);
        let x = self::row(from.as_ptr().expose_provenance(), count);
        let status = Normalizes::<{ Softmax::Plain }, { Width::Single }>::softmax(y, x, 0);
        self::written(status, to)
    };
    counts operator_fill f32 |at, count, _last| {
        // SAFETY: the answer block spans `count` elements past the skew.
        let to = unsafe { at.slice(ANSWER_BLOCK, count) };
        let y = self::row(to.as_mut_ptr().expose_provenance(), count);
        self::written(Fills::fill(y, f64::from(f32::level(0, 2)), 0.0), to)
    };
    counts operator_convert f32 |at, count, _last| {
        // SAFETY: two blocks of the state, each spanning `count` elements
        // past the skew.
        let (to, from) = unsafe { (at.slice::<i32>(ANSWER_BLOCK, count), at.slice(0, count)) };
        let y = self::operand(to.as_mut_ptr().expose_provenance(), Code::I32, &[count], &[1]);
        let x = self::row(from.as_ptr().expose_provenance(), count);
        self::written(Copies::<{ Rounding::Kept }>::copy(y, x), to)
    };
    counts operator_scan f32 |at, count, _last| {
        // SAFETY: two blocks of the state, each spanning `count` elements
        // past the skew.
        let (to, from) = unsafe { (at.slice(ANSWER_BLOCK, count), at.slice(0, count)) };
        <f32 as Scan<{ Running::Sum }>>::scan(count.max(1), from, to);
        to.last().map_or(0, |&x: &f32| x.bits())
    };
    counts operator_gemm f32 |at, count, _last| {
        // SAFETY: two blocks of the state, each spanning `count` elements
        // past the skew, and the answer block one.
        let (to, a, b) = unsafe {
            (at.slice(ANSWER_BLOCK, 1), at.slice(0, count), at.slice(1, count))
        };
        let y = self::operand(to.as_mut_ptr().expose_provenance(), Code::F32, &[1, 1], &[1, 1]);
        let a = self::operand(a.as_ptr().expose_provenance(), Code::F32, &[1, count], &[0, 1]);
        let b = self::operand(b.as_ptr().expose_provenance(), Code::F32, &[count, 1], &[1, 0]);
        self::written(Products::<{ Summation::Single }>::gemm(y, a, b, None, 1.0), to)
    };
}

lanes! {
    binary u8 cipher aes_encrypt_round
        <cipher::Block as cipher::Aes>::encrypt_round;
    binary u8 cipher aes_encrypt_last
        <cipher::Block as cipher::Aes>::encrypt_last;
    binary u8 cipher aes_decrypt_round
        <cipher::Block as cipher::Aes>::decrypt_round;
    binary u8 cipher aes_decrypt_last
        <cipher::Block as cipher::Aes>::decrypt_last;
    unary u8 cipher aes_inverse_mix_columns
        <cipher::Block as cipher::Aes>::inverse_mix_columns;
    binary u8 cipher aes_key_assist
        <cipher::Block as cipher::Aes>::key_assist;
    unary u32 cipher chacha_quarter_round
        <u32 as cipher::ChaCha>::quarter_round;
    unary u32 cipher chacha_double_round
        <u32 as cipher::ChaCha>::double_round;
}

lanes! {
    shuffle i8 vector i8x16_shuffle
        <vector::I8x16 as vector::Shuffle<{ vector::Name::I8x16Shuffle }>>::shuffle;
    binary i8 vector i8x16_swizzle
        <vector::I8x16 as vector::Swizzle<{ vector::Name::I8x16Swizzle }>>::swizzle;
    unary i8 vector i8x16_splat
        <i8 as vector::Splat<{ vector::Name::I8x16Splat }>>::splat;
    unary i16 vector i16x8_splat
        <i16 as vector::Splat<{ vector::Name::I16x8Splat }>>::splat;
    unary i32 vector i32x4_splat
        <i32 as vector::Splat<{ vector::Name::I32x4Splat }>>::splat;
    unary i64 vector i64x2_splat
        <i64 as vector::Splat<{ vector::Name::I64x2Splat }>>::splat;
    unary f32 vector f32x4_splat
        <f32 as vector::Splat<{ vector::Name::F32x4Splat }>>::splat;
    unary f64 vector f64x2_splat
        <f64 as vector::Splat<{ vector::Name::F64x2Splat }>>::splat;
    extract i8 vector i8x16_extract_lane_s
        <vector::I8x16 as vector::Extract<{ vector::Name::I8x16ExtractLaneS }>>::extract;
    extract u8 vector i8x16_extract_lane_u
        <vector::U8x16 as vector::Extract<{ vector::Name::I8x16ExtractLaneU }>>::extract;
    extract i16 vector i16x8_extract_lane_s
        <vector::I16x8 as vector::Extract<{ vector::Name::I16x8ExtractLaneS }>>::extract;
    extract u16 vector i16x8_extract_lane_u
        <vector::U16x8 as vector::Extract<{ vector::Name::I16x8ExtractLaneU }>>::extract;
    extract i32 vector i32x4_extract_lane
        <vector::I32x4 as vector::Extract<{ vector::Name::I32x4ExtractLane }>>::extract;
    extract i64 vector i64x2_extract_lane
        <vector::I64x2 as vector::Extract<{ vector::Name::I64x2ExtractLane }>>::extract;
    extract f32 vector f32x4_extract_lane
        <vector::F32x4 as vector::Extract<{ vector::Name::F32x4ExtractLane }>>::extract;
    extract f64 vector f64x2_extract_lane
        <vector::F64x2 as vector::Extract<{ vector::Name::F64x2ExtractLane }>>::extract;
    replace i8 vector i8x16_replace_lane
        <vector::I8x16 as vector::Replace<{ vector::Name::I8x16ReplaceLane }>>::replace;
    replace i16 vector i16x8_replace_lane
        <vector::I16x8 as vector::Replace<{ vector::Name::I16x8ReplaceLane }>>::replace;
    replace i32 vector i32x4_replace_lane
        <vector::I32x4 as vector::Replace<{ vector::Name::I32x4ReplaceLane }>>::replace;
    replace i64 vector i64x2_replace_lane
        <vector::I64x2 as vector::Replace<{ vector::Name::I64x2ReplaceLane }>>::replace;
    replace f32 vector f32x4_replace_lane
        <vector::F32x4 as vector::Replace<{ vector::Name::F32x4ReplaceLane }>>::replace;
    replace f64 vector f64x2_replace_lane
        <vector::F64x2 as vector::Replace<{ vector::Name::F64x2ReplaceLane }>>::replace;
    binary i8 vector i8x16_eq
        <vector::I8x16 as vector::Compare<{ vector::Name::I8x16Eq }>>::compare;
    binary i8 vector i8x16_ne
        <vector::I8x16 as vector::Compare<{ vector::Name::I8x16Ne }>>::compare;
    binary i8 vector i8x16_lt_s
        <vector::I8x16 as vector::Compare<{ vector::Name::I8x16LtS }>>::compare;
    binary u8 vector i8x16_lt_u
        <vector::U8x16 as vector::Compare<{ vector::Name::I8x16LtU }>>::compare;
    binary i8 vector i8x16_gt_s
        <vector::I8x16 as vector::Compare<{ vector::Name::I8x16GtS }>>::compare;
    binary u8 vector i8x16_gt_u
        <vector::U8x16 as vector::Compare<{ vector::Name::I8x16GtU }>>::compare;
    binary i8 vector i8x16_le_s
        <vector::I8x16 as vector::Compare<{ vector::Name::I8x16LeS }>>::compare;
    binary u8 vector i8x16_le_u
        <vector::U8x16 as vector::Compare<{ vector::Name::I8x16LeU }>>::compare;
    binary i8 vector i8x16_ge_s
        <vector::I8x16 as vector::Compare<{ vector::Name::I8x16GeS }>>::compare;
    binary u8 vector i8x16_ge_u
        <vector::U8x16 as vector::Compare<{ vector::Name::I8x16GeU }>>::compare;
    binary i16 vector i16x8_eq
        <vector::I16x8 as vector::Compare<{ vector::Name::I16x8Eq }>>::compare;
    binary i16 vector i16x8_ne
        <vector::I16x8 as vector::Compare<{ vector::Name::I16x8Ne }>>::compare;
    binary i16 vector i16x8_lt_s
        <vector::I16x8 as vector::Compare<{ vector::Name::I16x8LtS }>>::compare;
    binary u16 vector i16x8_lt_u
        <vector::U16x8 as vector::Compare<{ vector::Name::I16x8LtU }>>::compare;
    binary i16 vector i16x8_gt_s
        <vector::I16x8 as vector::Compare<{ vector::Name::I16x8GtS }>>::compare;
    binary u16 vector i16x8_gt_u
        <vector::U16x8 as vector::Compare<{ vector::Name::I16x8GtU }>>::compare;
    binary i16 vector i16x8_le_s
        <vector::I16x8 as vector::Compare<{ vector::Name::I16x8LeS }>>::compare;
    binary u16 vector i16x8_le_u
        <vector::U16x8 as vector::Compare<{ vector::Name::I16x8LeU }>>::compare;
    binary i16 vector i16x8_ge_s
        <vector::I16x8 as vector::Compare<{ vector::Name::I16x8GeS }>>::compare;
    binary u16 vector i16x8_ge_u
        <vector::U16x8 as vector::Compare<{ vector::Name::I16x8GeU }>>::compare;
    binary i32 vector i32x4_eq
        <vector::I32x4 as vector::Compare<{ vector::Name::I32x4Eq }>>::compare;
    binary i32 vector i32x4_ne
        <vector::I32x4 as vector::Compare<{ vector::Name::I32x4Ne }>>::compare;
    binary i32 vector i32x4_lt_s
        <vector::I32x4 as vector::Compare<{ vector::Name::I32x4LtS }>>::compare;
    binary u32 vector i32x4_lt_u
        <vector::U32x4 as vector::Compare<{ vector::Name::I32x4LtU }>>::compare;
    binary i32 vector i32x4_gt_s
        <vector::I32x4 as vector::Compare<{ vector::Name::I32x4GtS }>>::compare;
    binary u32 vector i32x4_gt_u
        <vector::U32x4 as vector::Compare<{ vector::Name::I32x4GtU }>>::compare;
    binary i32 vector i32x4_le_s
        <vector::I32x4 as vector::Compare<{ vector::Name::I32x4LeS }>>::compare;
    binary u32 vector i32x4_le_u
        <vector::U32x4 as vector::Compare<{ vector::Name::I32x4LeU }>>::compare;
    binary i32 vector i32x4_ge_s
        <vector::I32x4 as vector::Compare<{ vector::Name::I32x4GeS }>>::compare;
    binary u32 vector i32x4_ge_u
        <vector::U32x4 as vector::Compare<{ vector::Name::I32x4GeU }>>::compare;
    binary i64 vector i64x2_eq
        <vector::I64x2 as vector::Compare<{ vector::Name::I64x2Eq }>>::compare;
    binary i64 vector i64x2_ne
        <vector::I64x2 as vector::Compare<{ vector::Name::I64x2Ne }>>::compare;
    binary i64 vector i64x2_lt_s
        <vector::I64x2 as vector::Compare<{ vector::Name::I64x2LtS }>>::compare;
    binary i64 vector i64x2_gt_s
        <vector::I64x2 as vector::Compare<{ vector::Name::I64x2GtS }>>::compare;
    binary i64 vector i64x2_le_s
        <vector::I64x2 as vector::Compare<{ vector::Name::I64x2LeS }>>::compare;
    binary i64 vector i64x2_ge_s
        <vector::I64x2 as vector::Compare<{ vector::Name::I64x2GeS }>>::compare;
    binary f32 vector f32x4_eq
        <vector::F32x4 as vector::Compare<{ vector::Name::F32x4Eq }>>::compare;
    binary f32 vector f32x4_ne
        <vector::F32x4 as vector::Compare<{ vector::Name::F32x4Ne }>>::compare;
    binary f32 vector f32x4_lt
        <vector::F32x4 as vector::Compare<{ vector::Name::F32x4Lt }>>::compare;
    binary f32 vector f32x4_gt
        <vector::F32x4 as vector::Compare<{ vector::Name::F32x4Gt }>>::compare;
    binary f32 vector f32x4_le
        <vector::F32x4 as vector::Compare<{ vector::Name::F32x4Le }>>::compare;
    binary f32 vector f32x4_ge
        <vector::F32x4 as vector::Compare<{ vector::Name::F32x4Ge }>>::compare;
    binary f64 vector f64x2_eq
        <vector::F64x2 as vector::Compare<{ vector::Name::F64x2Eq }>>::compare;
    binary f64 vector f64x2_ne
        <vector::F64x2 as vector::Compare<{ vector::Name::F64x2Ne }>>::compare;
    binary f64 vector f64x2_lt
        <vector::F64x2 as vector::Compare<{ vector::Name::F64x2Lt }>>::compare;
    binary f64 vector f64x2_gt
        <vector::F64x2 as vector::Compare<{ vector::Name::F64x2Gt }>>::compare;
    binary f64 vector f64x2_le
        <vector::F64x2 as vector::Compare<{ vector::Name::F64x2Le }>>::compare;
    binary f64 vector f64x2_ge
        <vector::F64x2 as vector::Compare<{ vector::Name::F64x2Ge }>>::compare;
    unary u64 vector v128_not
        <vector::U64x2 as vector::Map<{ vector::Name::V128Not }>>::map;
    binary u64 vector v128_and
        <vector::U64x2 as vector::Zip<{ vector::Name::V128And }>>::zip;
    binary u64 vector v128_andnot
        <vector::U64x2 as vector::Zip<{ vector::Name::V128Andnot }>>::zip;
    binary u64 vector v128_or
        <vector::U64x2 as vector::Zip<{ vector::Name::V128Or }>>::zip;
    binary u64 vector v128_xor
        <vector::U64x2 as vector::Zip<{ vector::Name::V128Xor }>>::zip;
    ternary u64 vector v128_bitselect
        <vector::U64x2 as vector::Blend<{ vector::Name::V128Bitselect }>>::blend;
    unary u64 vector v128_any_true
        <vector::U64x2 as vector::AnyTrue<{ vector::Name::V128AnyTrue }>>::any_true;
    unary i8 vector i8x16_abs
        <vector::I8x16 as vector::Map<{ vector::Name::I8x16Abs }>>::map;
    unary i8 vector i8x16_neg
        <vector::I8x16 as vector::Map<{ vector::Name::I8x16Neg }>>::map;
    unary u8 vector i8x16_popcnt
        <vector::U8x16 as vector::Map<{ vector::Name::I8x16Popcnt }>>::map;
    unary i8 vector i8x16_all_true
        <vector::I8x16 as vector::AllTrue<{ vector::Name::I8x16AllTrue }>>::all_true;
    unary i8 vector i8x16_bitmask
        <vector::I8x16 as vector::Bitmask<{ vector::Name::I8x16Bitmask }>>::bitmask;
    binary i16 vector i8x16_narrow_i16x8_s
        <vector::I16x8 as vector::Narrow<{ vector::Name::I8x16NarrowI16x8S }>>::narrow;
    binary i16 vector i8x16_narrow_i16x8_u
        <vector::I16x8 as vector::Narrow<{ vector::Name::I8x16NarrowI16x8U }>>::narrow;
    binary i8 vector i8x16_shl
        <vector::I8x16 as vector::Shift<{ vector::Name::I8x16Shl }>>::shift;
    binary i8 vector i8x16_shr_s
        <vector::I8x16 as vector::Shift<{ vector::Name::I8x16ShrS }>>::shift;
    binary u8 vector i8x16_shr_u
        <vector::U8x16 as vector::Shift<{ vector::Name::I8x16ShrU }>>::shift;
    binary i8 vector i8x16_add
        <vector::I8x16 as vector::Zip<{ vector::Name::I8x16Add }>>::zip;
    binary i8 vector i8x16_add_sat_s
        <vector::I8x16 as vector::Zip<{ vector::Name::I8x16AddSatS }>>::zip;
    binary u8 vector i8x16_add_sat_u
        <vector::U8x16 as vector::Zip<{ vector::Name::I8x16AddSatU }>>::zip;
    binary i8 vector i8x16_sub
        <vector::I8x16 as vector::Zip<{ vector::Name::I8x16Sub }>>::zip;
    binary i8 vector i8x16_sub_sat_s
        <vector::I8x16 as vector::Zip<{ vector::Name::I8x16SubSatS }>>::zip;
    binary u8 vector i8x16_sub_sat_u
        <vector::U8x16 as vector::Zip<{ vector::Name::I8x16SubSatU }>>::zip;
    binary i8 vector i8x16_min_s
        <vector::I8x16 as vector::Zip<{ vector::Name::I8x16MinS }>>::zip;
    binary u8 vector i8x16_min_u
        <vector::U8x16 as vector::Zip<{ vector::Name::I8x16MinU }>>::zip;
    binary i8 vector i8x16_max_s
        <vector::I8x16 as vector::Zip<{ vector::Name::I8x16MaxS }>>::zip;
    binary u8 vector i8x16_max_u
        <vector::U8x16 as vector::Zip<{ vector::Name::I8x16MaxU }>>::zip;
    binary u8 vector i8x16_avgr_u
        <vector::U8x16 as vector::Zip<{ vector::Name::I8x16AvgrU }>>::zip;
    unary i8 vector i16x8_extadd_pairwise_i8x16_s
        <vector::I8x16 as vector::Extadd<{ vector::Name::I16x8ExtaddPairwiseI8x16S }>>::extadd;
    unary u8 vector i16x8_extadd_pairwise_i8x16_u
        <vector::U8x16 as vector::Extadd<{ vector::Name::I16x8ExtaddPairwiseI8x16U }>>::extadd;
    unary i16 vector i16x8_abs
        <vector::I16x8 as vector::Map<{ vector::Name::I16x8Abs }>>::map;
    unary i16 vector i16x8_neg
        <vector::I16x8 as vector::Map<{ vector::Name::I16x8Neg }>>::map;
    binary i16 vector i16x8_q15mulr_sat_s
        <vector::I16x8 as vector::Zip<{ vector::Name::I16x8Q15mulrSatS }>>::zip;
    unary i16 vector i16x8_all_true
        <vector::I16x8 as vector::AllTrue<{ vector::Name::I16x8AllTrue }>>::all_true;
    unary i16 vector i16x8_bitmask
        <vector::I16x8 as vector::Bitmask<{ vector::Name::I16x8Bitmask }>>::bitmask;
    binary i32 vector i16x8_narrow_i32x4_s
        <vector::I32x4 as vector::Narrow<{ vector::Name::I16x8NarrowI32x4S }>>::narrow;
    binary i32 vector i16x8_narrow_i32x4_u
        <vector::I32x4 as vector::Narrow<{ vector::Name::I16x8NarrowI32x4U }>>::narrow;
    unary i8 vector i16x8_extend_low_i8x16_s
        <vector::I8x16 as vector::Extend<{ vector::Name::I16x8ExtendLowI8x16S }>>::extend;
    unary i8 vector i16x8_extend_high_i8x16_s
        <vector::I8x16 as vector::Extend<{ vector::Name::I16x8ExtendHighI8x16S }>>::extend;
    unary u8 vector i16x8_extend_low_i8x16_u
        <vector::U8x16 as vector::Extend<{ vector::Name::I16x8ExtendLowI8x16U }>>::extend;
    unary u8 vector i16x8_extend_high_i8x16_u
        <vector::U8x16 as vector::Extend<{ vector::Name::I16x8ExtendHighI8x16U }>>::extend;
    binary i16 vector i16x8_shl
        <vector::I16x8 as vector::Shift<{ vector::Name::I16x8Shl }>>::shift;
    binary i16 vector i16x8_shr_s
        <vector::I16x8 as vector::Shift<{ vector::Name::I16x8ShrS }>>::shift;
    binary u16 vector i16x8_shr_u
        <vector::U16x8 as vector::Shift<{ vector::Name::I16x8ShrU }>>::shift;
    binary i16 vector i16x8_add
        <vector::I16x8 as vector::Zip<{ vector::Name::I16x8Add }>>::zip;
    binary i16 vector i16x8_add_sat_s
        <vector::I16x8 as vector::Zip<{ vector::Name::I16x8AddSatS }>>::zip;
    binary u16 vector i16x8_add_sat_u
        <vector::U16x8 as vector::Zip<{ vector::Name::I16x8AddSatU }>>::zip;
    binary i16 vector i16x8_sub
        <vector::I16x8 as vector::Zip<{ vector::Name::I16x8Sub }>>::zip;
    binary i16 vector i16x8_sub_sat_s
        <vector::I16x8 as vector::Zip<{ vector::Name::I16x8SubSatS }>>::zip;
    binary u16 vector i16x8_sub_sat_u
        <vector::U16x8 as vector::Zip<{ vector::Name::I16x8SubSatU }>>::zip;
    binary i16 vector i16x8_mul
        <vector::I16x8 as vector::Zip<{ vector::Name::I16x8Mul }>>::zip;
    binary i16 vector i16x8_min_s
        <vector::I16x8 as vector::Zip<{ vector::Name::I16x8MinS }>>::zip;
    binary u16 vector i16x8_min_u
        <vector::U16x8 as vector::Zip<{ vector::Name::I16x8MinU }>>::zip;
    binary i16 vector i16x8_max_s
        <vector::I16x8 as vector::Zip<{ vector::Name::I16x8MaxS }>>::zip;
    binary u16 vector i16x8_max_u
        <vector::U16x8 as vector::Zip<{ vector::Name::I16x8MaxU }>>::zip;
    binary u16 vector i16x8_avgr_u
        <vector::U16x8 as vector::Zip<{ vector::Name::I16x8AvgrU }>>::zip;
    binary i8 vector i16x8_extmul_low_i8x16_s
        <vector::I8x16 as vector::Extmul<{ vector::Name::I16x8ExtmulLowI8x16S }>>::extmul;
    binary i8 vector i16x8_extmul_high_i8x16_s
        <vector::I8x16 as vector::Extmul<{ vector::Name::I16x8ExtmulHighI8x16S }>>::extmul;
    binary u8 vector i16x8_extmul_low_i8x16_u
        <vector::U8x16 as vector::Extmul<{ vector::Name::I16x8ExtmulLowI8x16U }>>::extmul;
    binary u8 vector i16x8_extmul_high_i8x16_u
        <vector::U8x16 as vector::Extmul<{ vector::Name::I16x8ExtmulHighI8x16U }>>::extmul;
    unary i16 vector i32x4_extadd_pairwise_i16x8_s
        <vector::I16x8 as vector::Extadd<{ vector::Name::I32x4ExtaddPairwiseI16x8S }>>::extadd;
    unary u16 vector i32x4_extadd_pairwise_i16x8_u
        <vector::U16x8 as vector::Extadd<{ vector::Name::I32x4ExtaddPairwiseI16x8U }>>::extadd;
    unary i32 vector i32x4_abs
        <vector::I32x4 as vector::Map<{ vector::Name::I32x4Abs }>>::map;
    unary i32 vector i32x4_neg
        <vector::I32x4 as vector::Map<{ vector::Name::I32x4Neg }>>::map;
    unary i32 vector i32x4_all_true
        <vector::I32x4 as vector::AllTrue<{ vector::Name::I32x4AllTrue }>>::all_true;
    unary i32 vector i32x4_bitmask
        <vector::I32x4 as vector::Bitmask<{ vector::Name::I32x4Bitmask }>>::bitmask;
    unary i16 vector i32x4_extend_low_i16x8_s
        <vector::I16x8 as vector::Extend<{ vector::Name::I32x4ExtendLowI16x8S }>>::extend;
    unary i16 vector i32x4_extend_high_i16x8_s
        <vector::I16x8 as vector::Extend<{ vector::Name::I32x4ExtendHighI16x8S }>>::extend;
    unary u16 vector i32x4_extend_low_i16x8_u
        <vector::U16x8 as vector::Extend<{ vector::Name::I32x4ExtendLowI16x8U }>>::extend;
    unary u16 vector i32x4_extend_high_i16x8_u
        <vector::U16x8 as vector::Extend<{ vector::Name::I32x4ExtendHighI16x8U }>>::extend;
    binary i32 vector i32x4_shl
        <vector::I32x4 as vector::Shift<{ vector::Name::I32x4Shl }>>::shift;
    binary i32 vector i32x4_shr_s
        <vector::I32x4 as vector::Shift<{ vector::Name::I32x4ShrS }>>::shift;
    binary u32 vector i32x4_shr_u
        <vector::U32x4 as vector::Shift<{ vector::Name::I32x4ShrU }>>::shift;
    binary i32 vector i32x4_add
        <vector::I32x4 as vector::Zip<{ vector::Name::I32x4Add }>>::zip;
    binary i32 vector i32x4_sub
        <vector::I32x4 as vector::Zip<{ vector::Name::I32x4Sub }>>::zip;
    binary i32 vector i32x4_mul
        <vector::I32x4 as vector::Zip<{ vector::Name::I32x4Mul }>>::zip;
    binary i32 vector i32x4_min_s
        <vector::I32x4 as vector::Zip<{ vector::Name::I32x4MinS }>>::zip;
    binary u32 vector i32x4_min_u
        <vector::U32x4 as vector::Zip<{ vector::Name::I32x4MinU }>>::zip;
    binary i32 vector i32x4_max_s
        <vector::I32x4 as vector::Zip<{ vector::Name::I32x4MaxS }>>::zip;
    binary u32 vector i32x4_max_u
        <vector::U32x4 as vector::Zip<{ vector::Name::I32x4MaxU }>>::zip;
    binary i16 vector i32x4_dot_i16x8_s
        <vector::I16x8 as vector::Dot<{ vector::Name::I32x4DotI16x8S }>>::dot;
    binary i16 vector i32x4_extmul_low_i16x8_s
        <vector::I16x8 as vector::Extmul<{ vector::Name::I32x4ExtmulLowI16x8S }>>::extmul;
    binary i16 vector i32x4_extmul_high_i16x8_s
        <vector::I16x8 as vector::Extmul<{ vector::Name::I32x4ExtmulHighI16x8S }>>::extmul;
    binary u16 vector i32x4_extmul_low_i16x8_u
        <vector::U16x8 as vector::Extmul<{ vector::Name::I32x4ExtmulLowI16x8U }>>::extmul;
    binary u16 vector i32x4_extmul_high_i16x8_u
        <vector::U16x8 as vector::Extmul<{ vector::Name::I32x4ExtmulHighI16x8U }>>::extmul;
    unary i64 vector i64x2_abs
        <vector::I64x2 as vector::Map<{ vector::Name::I64x2Abs }>>::map;
    unary i64 vector i64x2_neg
        <vector::I64x2 as vector::Map<{ vector::Name::I64x2Neg }>>::map;
    unary i64 vector i64x2_all_true
        <vector::I64x2 as vector::AllTrue<{ vector::Name::I64x2AllTrue }>>::all_true;
    unary i64 vector i64x2_bitmask
        <vector::I64x2 as vector::Bitmask<{ vector::Name::I64x2Bitmask }>>::bitmask;
    unary i32 vector i64x2_extend_low_i32x4_s
        <vector::I32x4 as vector::Extend<{ vector::Name::I64x2ExtendLowI32x4S }>>::extend;
    unary i32 vector i64x2_extend_high_i32x4_s
        <vector::I32x4 as vector::Extend<{ vector::Name::I64x2ExtendHighI32x4S }>>::extend;
    unary u32 vector i64x2_extend_low_i32x4_u
        <vector::U32x4 as vector::Extend<{ vector::Name::I64x2ExtendLowI32x4U }>>::extend;
    unary u32 vector i64x2_extend_high_i32x4_u
        <vector::U32x4 as vector::Extend<{ vector::Name::I64x2ExtendHighI32x4U }>>::extend;
    binary i64 vector i64x2_shl
        <vector::I64x2 as vector::Shift<{ vector::Name::I64x2Shl }>>::shift;
    binary i64 vector i64x2_shr_s
        <vector::I64x2 as vector::Shift<{ vector::Name::I64x2ShrS }>>::shift;
    binary u64 vector i64x2_shr_u
        <vector::U64x2 as vector::Shift<{ vector::Name::I64x2ShrU }>>::shift;
    binary i64 vector i64x2_add
        <vector::I64x2 as vector::Zip<{ vector::Name::I64x2Add }>>::zip;
    binary i64 vector i64x2_sub
        <vector::I64x2 as vector::Zip<{ vector::Name::I64x2Sub }>>::zip;
    binary i64 vector i64x2_mul
        <vector::I64x2 as vector::Zip<{ vector::Name::I64x2Mul }>>::zip;
    binary i32 vector i64x2_extmul_low_i32x4_s
        <vector::I32x4 as vector::Extmul<{ vector::Name::I64x2ExtmulLowI32x4S }>>::extmul;
    binary i32 vector i64x2_extmul_high_i32x4_s
        <vector::I32x4 as vector::Extmul<{ vector::Name::I64x2ExtmulHighI32x4S }>>::extmul;
    binary u32 vector i64x2_extmul_low_i32x4_u
        <vector::U32x4 as vector::Extmul<{ vector::Name::I64x2ExtmulLowI32x4U }>>::extmul;
    binary u32 vector i64x2_extmul_high_i32x4_u
        <vector::U32x4 as vector::Extmul<{ vector::Name::I64x2ExtmulHighI32x4U }>>::extmul;
    unary f32 vector f32x4_ceil
        <vector::F32x4 as vector::Map<{ vector::Name::F32x4Ceil }>>::map;
    unary f32 vector f32x4_floor
        <vector::F32x4 as vector::Map<{ vector::Name::F32x4Floor }>>::map;
    unary f32 vector f32x4_trunc
        <vector::F32x4 as vector::Map<{ vector::Name::F32x4Trunc }>>::map;
    unary f32 vector f32x4_nearest
        <vector::F32x4 as vector::Map<{ vector::Name::F32x4Nearest }>>::map;
    unary f32 vector f32x4_abs
        <vector::F32x4 as vector::Map<{ vector::Name::F32x4Abs }>>::map;
    unary f32 vector f32x4_neg
        <vector::F32x4 as vector::Map<{ vector::Name::F32x4Neg }>>::map;
    unary f32 vector f32x4_sqrt
        <vector::F32x4 as vector::Map<{ vector::Name::F32x4Sqrt }>>::map;
    binary f32 vector f32x4_add
        <vector::F32x4 as vector::Zip<{ vector::Name::F32x4Add }>>::zip;
    binary f32 vector f32x4_sub
        <vector::F32x4 as vector::Zip<{ vector::Name::F32x4Sub }>>::zip;
    binary f32 vector f32x4_mul
        <vector::F32x4 as vector::Zip<{ vector::Name::F32x4Mul }>>::zip;
    binary f32 vector f32x4_div
        <vector::F32x4 as vector::Zip<{ vector::Name::F32x4Div }>>::zip;
    binary f32 vector f32x4_min
        <vector::F32x4 as vector::Zip<{ vector::Name::F32x4Min }>>::zip;
    binary f32 vector f32x4_max
        <vector::F32x4 as vector::Zip<{ vector::Name::F32x4Max }>>::zip;
    binary f32 vector f32x4_pmin
        <vector::F32x4 as vector::Zip<{ vector::Name::F32x4Pmin }>>::zip;
    binary f32 vector f32x4_pmax
        <vector::F32x4 as vector::Zip<{ vector::Name::F32x4Pmax }>>::zip;
    unary f64 vector f64x2_ceil
        <vector::F64x2 as vector::Map<{ vector::Name::F64x2Ceil }>>::map;
    unary f64 vector f64x2_floor
        <vector::F64x2 as vector::Map<{ vector::Name::F64x2Floor }>>::map;
    unary f64 vector f64x2_trunc
        <vector::F64x2 as vector::Map<{ vector::Name::F64x2Trunc }>>::map;
    unary f64 vector f64x2_nearest
        <vector::F64x2 as vector::Map<{ vector::Name::F64x2Nearest }>>::map;
    unary f64 vector f64x2_abs
        <vector::F64x2 as vector::Map<{ vector::Name::F64x2Abs }>>::map;
    unary f64 vector f64x2_neg
        <vector::F64x2 as vector::Map<{ vector::Name::F64x2Neg }>>::map;
    unary f64 vector f64x2_sqrt
        <vector::F64x2 as vector::Map<{ vector::Name::F64x2Sqrt }>>::map;
    binary f64 vector f64x2_add
        <vector::F64x2 as vector::Zip<{ vector::Name::F64x2Add }>>::zip;
    binary f64 vector f64x2_sub
        <vector::F64x2 as vector::Zip<{ vector::Name::F64x2Sub }>>::zip;
    binary f64 vector f64x2_mul
        <vector::F64x2 as vector::Zip<{ vector::Name::F64x2Mul }>>::zip;
    binary f64 vector f64x2_div
        <vector::F64x2 as vector::Zip<{ vector::Name::F64x2Div }>>::zip;
    binary f64 vector f64x2_min
        <vector::F64x2 as vector::Zip<{ vector::Name::F64x2Min }>>::zip;
    binary f64 vector f64x2_max
        <vector::F64x2 as vector::Zip<{ vector::Name::F64x2Max }>>::zip;
    binary f64 vector f64x2_pmin
        <vector::F64x2 as vector::Zip<{ vector::Name::F64x2Pmin }>>::zip;
    binary f64 vector f64x2_pmax
        <vector::F64x2 as vector::Zip<{ vector::Name::F64x2Pmax }>>::zip;
    unary f32 vector i32x4_trunc_sat_f32x4_s
        <vector::F32x4 as vector::Map<{ vector::Name::I32x4TruncSatF32x4S }>>::map;
    unary f32 vector i32x4_trunc_sat_f32x4_u
        <vector::F32x4 as vector::Map<{ vector::Name::I32x4TruncSatF32x4U }>>::map;
    unary i32 vector f32x4_convert_i32x4_s
        <vector::I32x4 as vector::Map<{ vector::Name::F32x4ConvertI32x4S }>>::map;
    unary u32 vector f32x4_convert_i32x4_u
        <vector::U32x4 as vector::Map<{ vector::Name::F32x4ConvertI32x4U }>>::map;
    unary f64 vector i32x4_trunc_sat_f64x2_s_zero
        <vector::F64x2 as vector::Zero<{ vector::Name::I32x4TruncSatF64x2SZero }>>::zero;
    unary f64 vector i32x4_trunc_sat_f64x2_u_zero
        <vector::F64x2 as vector::Zero<{ vector::Name::I32x4TruncSatF64x2UZero }>>::zero;
    unary i32 vector f64x2_convert_low_i32x4_s
        <vector::I32x4 as vector::Extend<{ vector::Name::F64x2ConvertLowI32x4S }>>::extend;
    unary u32 vector f64x2_convert_low_i32x4_u
        <vector::U32x4 as vector::Extend<{ vector::Name::F64x2ConvertLowI32x4U }>>::extend;
    unary f64 vector f32x4_demote_f64x2_zero
        <vector::F64x2 as vector::Zero<{ vector::Name::F32x4DemoteF64x2Zero }>>::zero;
    unary f32 vector f64x2_promote_low_f32x4
        <vector::F32x4 as vector::Extend<{ vector::Name::F64x2PromoteLowF32x4 }>>::extend;
}
