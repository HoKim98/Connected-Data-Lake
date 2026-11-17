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

use polyasm_plugin_cipher as cipher;
use polyasm_plugin_math as math;
use polyasm_plugin_matrix as matrix;
use polyasm_plugin_memory as memory;
use polyasm_plugin_vector::{self as vector, Binary, Unary};
use wasm_direct_core::{
    export,
    math::{
        kernel::code,
        op::{self, View},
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
    ($($shape:ident $lane:ident $set:ident $name:ident;)+) => {$(
        fn ${concat($set, _, $name)}(
            count: usize,
            index: usize,
            unaligned: bool,
            times: usize,
        ) -> u64 {
            let call = lanes!(@$shape $lane $set::${concat(__, $name)});
            lanes::<$lane, _>(count, index, unaligned, times, call)
        }

        counts!(${concat($set, _, $name)});
    )+};
    (@unary $lane:ident $call:path) => {
        // SAFETY: `k` stays below the count of the state.
        |at: At, k| unsafe { $call(at.get(0, k)) }
    };
    (@binary $lane:ident $call:path) => {
        // SAFETY: `k` stays below the count of the state.
        |at: At, k| unsafe { $call(at.get(0, k), at.get(1, k)) }
    };
    (@ternary $lane:ident $call:path) => {
        // SAFETY: `k` stays below the count of the state.
        |at: At, k| unsafe { $call(at.get(0, k), at.get(1, k), at.get(2, k)) }
    };
    (@shuffle $lane:ident $call:path) => {
        |at: At, k| {
            // SAFETY: `k` stays below the count of the state.
            let (a, b, lanes) = unsafe { (at.get(0, k), at.get(1, k), at.get(2, k)) };
            let lanes: [u8; VECTOR_BYTES] = lanes;
            $call(a, b, lanes.map(|lane| lane & SHUFFLE_LANES))
        }
    };
    (@extract $lane:ident $call:path) => {
        // SAFETY: `k` stays below the count of the state.
        |at: At, k| unsafe { $call(at.get(0, k), k % (VECTOR_BYTES / size_of::<$lane>())) }
    };
    (@replace $lane:ident $call:path) => {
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
    ($($ty:ident),+) => {$(
        floats!(@map $ty: Abs abs, Neg neg, Sqrt sqrt, Ceil ceil, Floor floor,
            Trunc trunc, Nearest nearest);
        floats!(@zip $ty: Add add, Sub sub, Mul mul, Div div, Min min, Max max,
            Copysign copysign);
    )+};
    (@map $ty:ident: $($op:ident $name:ident),+) => {
        slices! {$(
            counts ${concat(vector_map_, $ty, _, $name)} $ty |at, count, _last| {
                // SAFETY: two blocks of the state, each spanning `count`
                // elements past the skew.
                let (to, from) = unsafe { (at.slice(ANSWER_BLOCK, count), at.slice(0, count)) };
                vector::${concat(__map_, $ty)}(Unary::$op, to, from);
                to.last().map_or(0, |&x: &$ty| x.bits())
            };
        )+}
    };
    (@zip $ty:ident: $($op:ident $name:ident),+) => {
        slices! {$(
            counts ${concat(vector_zip_, $ty, _, $name)} $ty |at, count, _last| {
                // SAFETY: three blocks of the state, each spanning `count`
                // elements past the skew.
                let (to, a, b) = unsafe {
                    (at.slice(ANSWER_BLOCK, count), at.slice(0, count), at.slice(1, count))
                };
                vector::${concat(__zip_, $ty)}(Binary::$op, to, a, b);
                to.last().map_or(0, |&x: &$ty| x.bits())
            };
            counts ${concat(vector_reduce_, $ty, _, $name)} $ty |at, count, last| {
                // SAFETY: a block of the state spanning `count` elements past
                // the skew.
                let from = unsafe { at.slice(0, count) };
                let start = <$ty>::from_bits(last.try_into().unwrap_or_default());
                vector::${concat(__reduce_, $ty)}(Binary::$op, start, from).bits()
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
                    *to = math::${concat(__pow_, $ty)}(x, y);
                }
                to.last().map_or(0, |&x: &$ty| x.bits())
            };
            counts ${concat(math_softmax_, $ty)} $ty |at, count, _last| {
                // SAFETY: two blocks of the state, each spanning `count`
                // elements past the skew.
                let (to, from) = unsafe { (at.slice(ANSWER_BLOCK, count), at.slice(0, count)) };
                math::${concat(__softmax_, $ty)}(to, from);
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
                    *to = math::${concat(__, $name, _, $ty)}(x);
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
                matrix::${concat(__axpy_, $ty)}($alpha, x, y);
                y.last().map_or(0, |&y: &$ty| y.bits())
            };
        )+}
    };
}

floats!(f32, f64);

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
        vector::__gather_u32(to, from, indices);
        to.last().map_or(0, |&x: &u32| x.bits())
    };
    bytes cipher_crc32 u8 |at, count, last| {
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        let bytes = unsafe { at.slice(0, count) };
        cipher::__crc32(last.try_into().unwrap_or_default(), bytes).bits()
    };
    bytes memory_copy u8 |at, count, _last| {
        // SAFETY: two blocks of the state, apart, each spanning `count` bytes
        // past the skew.
        let (to, from) = unsafe { (at.slice::<u8>(ANSWER_BLOCK, count), at.slice::<u8>(0, count)) };
        // SAFETY: as above.
        unsafe { memory::__copy(to.as_mut_ptr(), from.as_ptr(), count) };
        to.last().map_or(0, |&x| x.bits())
    };
    bytes memory_copy_within u8 |at, count, _last| {
        // SAFETY: two blocks of the state, apart, each spanning `count` bytes
        // past the skew.
        let (to, from) = unsafe { (at.slice::<u8>(ANSWER_BLOCK, count), at.slice::<u8>(0, count)) };
        // SAFETY: as above.
        unsafe { memory::__copy_within(to.as_mut_ptr(), from.as_ptr(), count) };
        to.last().map_or(0, |&x| x.bits())
    };
    bytes memory_fill u8 |at, count, _last| {
        // SAFETY: the answer block spans `count` bytes past the skew.
        let to = unsafe { at.slice::<u8>(ANSWER_BLOCK, count) };
        // SAFETY: as above.
        unsafe { memory::__fill(to.as_mut_ptr(), needle(), count) };
        to.last().map_or(0, |&x| x.bits())
    };
    bytes memory_compare u8 |at, count, _last| {
        // SAFETY: two blocks of the state, each spanning `count` bytes past
        // the skew.
        let (a, b) = unsafe { (at.slice::<u8>(0, count), at.slice::<u8>(2, count)) };
        // SAFETY: as above.
        unsafe { memory::__compare(a.as_ptr(), b.as_ptr(), count) }.bits()
    };
    bytes memory_find u8 |at, count, _last| {
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        memory::__find(unsafe { at.slice(0, count) }, needle()).bits()
    };
    bytes memory_find_last u8 |at, count, _last| {
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        memory::__find_last(unsafe { at.slice(0, count) }, needle()).bits()
    };
    bytes memory_find_two u8 |at, count, _last| {
        let (first, second) = (needle(), needle() ^ 1);
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        memory::__find_two(unsafe { at.slice(0, count) }, first, second).bits()
    };
    bytes memory_find_last_two u8 |at, count, _last| {
        let (first, second) = (needle(), needle() ^ 1);
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        let haystack = unsafe { at.slice(0, count) };
        memory::__find_last_two(haystack, first, second).bits()
    };
    bytes memory_find_three u8 |at, count, _last| {
        let (first, second, third) = (needle(), needle() ^ 1, needle() ^ 2);
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        let haystack = unsafe { at.slice(0, count) };
        memory::__find_three(haystack, first, second, third).bits()
    };
    bytes memory_find_last_three u8 |at, count, _last| {
        let (first, second, third) = (needle(), needle() ^ 1, needle() ^ 2);
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        let haystack = unsafe { at.slice(0, count) };
        memory::__find_last_three(haystack, first, second, third).bits()
    };
    bytes memory_find_substring u8 |at, count, _last| {
        let needle = [needle(); 2];
        // SAFETY: a block of the state spanning `count` bytes past the skew.
        memory::__find_substring(unsafe { at.slice(0, count) }, &needle).bits()
    };
}

/// Answers the bits of the last element of `values` once `status` reads
/// zero, and `u64::MAX` where the operator answered a status.
fn written<T: Answer>(
    status: core::result::Result<(), u64>,
    values: &[T],
) -> u64 {
    status.map_or(u64::MAX, |()| values.last().map_or(0, |&x| x.bits()))
}

slices! {
    counts operator_map_unary f32 |at, count, _last| {
        // SAFETY: two blocks of the state, each spanning `count` elements
        // past the skew.
        let (to, from) = unsafe { (at.slice(ANSWER_BLOCK, count), at.slice(0, count)) };
        self::written(op::silu(View::f32_mut(to), View::f32(from)), to)
    };
    counts operator_map_binary f32 |at, count, _last| {
        // SAFETY: three blocks of the state, each spanning `count` elements
        // past the skew.
        let (to, a, b) = unsafe {
            (at.slice(ANSWER_BLOCK, count), at.slice(0, count), at.slice(1, count))
        };
        let status = op::add(View::f32_mut(to), View::f32(a), View::f32(b), 1.0);
        self::written(status, to)
    };
    counts operator_reduce f32 |at, count, _last| {
        // SAFETY: two blocks of the state, the first spanning `count`
        // elements and the answer block one past the skew.
        let (to, from) = unsafe { (at.slice(ANSWER_BLOCK, 1), at.slice(0, count)) };
        let status = op::sum(View::f32_mut(to), View::f32(from), &[0], true);
        self::written(status, to)
    };
    counts operator_softmax f32 |at, count, _last| {
        // SAFETY: two blocks of the state, each spanning `count` elements
        // past the skew.
        let (to, from) = unsafe { (at.slice(ANSWER_BLOCK, count), at.slice(0, count)) };
        let status = op::softmax(View::f32_mut(to), View::f32(from), 0, false);
        self::written(status, to)
    };
    counts operator_fill f32 |at, count, _last| {
        // SAFETY: the answer block spans `count` elements past the skew.
        let to = unsafe { at.slice(ANSWER_BLOCK, count) };
        self::written(op::full(View::f32_mut(to), f64::from(f32::level(0, 2))), to)
    };
    counts operator_convert f32 |at, count, _last| {
        // SAFETY: two blocks of the state, each spanning `count` elements
        // past the skew.
        let (to, from) = unsafe { (at.slice::<i32>(ANSWER_BLOCK, count), at.slice(0, count)) };
        self::written(op::copy(View::of_mut(to, code::I32), View::f32(from)), to)
    };
    counts operator_scan f32 |at, count, _last| {
        // SAFETY: two blocks of the state, each spanning `count` elements
        // past the skew.
        let (to, from) = unsafe { (at.slice(ANSWER_BLOCK, count), at.slice(0, count)) };
        self::written(op::cumsum(View::f32_mut(to), View::f32(from), 0), to)
    };
    counts operator_gemm f32 |at, count, _last| {
        // SAFETY: two blocks of the state, each spanning `count` elements
        // past the skew, and the answer block one.
        let (to, a, b) = unsafe {
            (at.slice(ANSWER_BLOCK, 1), at.slice(0, count), at.slice(1, count))
        };
        let (a, b) = (View::f32(a).shape(&[1, count]), View::f32(b).shape(&[count, 1]));
        self::written(op::mm(View::f32_mut(to).shape(&[1, 1]), a, b), to)
    };
}

lanes! {
    binary u8 cipher aes_encrypt_round;
    binary u8 cipher aes_encrypt_last;
    binary u8 cipher aes_decrypt_round;
    binary u8 cipher aes_decrypt_last;
    unary u8 cipher aes_inverse_mix_columns;
    binary u8 cipher aes_key_assist;
    unary u32 cipher chacha_quarter_round;
    unary u32 cipher chacha_double_round;
}

lanes! {
    shuffle i8 vector i8x16_shuffle;
    binary i8 vector i8x16_swizzle;
    unary i8 vector i8x16_splat;
    unary i16 vector i16x8_splat;
    unary i32 vector i32x4_splat;
    unary i64 vector i64x2_splat;
    unary f32 vector f32x4_splat;
    unary f64 vector f64x2_splat;
    extract i8 vector i8x16_extract_lane_s;
    extract u8 vector i8x16_extract_lane_u;
    extract i16 vector i16x8_extract_lane_s;
    extract u16 vector i16x8_extract_lane_u;
    extract i32 vector i32x4_extract_lane;
    extract i64 vector i64x2_extract_lane;
    extract f32 vector f32x4_extract_lane;
    extract f64 vector f64x2_extract_lane;
    replace i8 vector i8x16_replace_lane;
    replace i16 vector i16x8_replace_lane;
    replace i32 vector i32x4_replace_lane;
    replace i64 vector i64x2_replace_lane;
    replace f32 vector f32x4_replace_lane;
    replace f64 vector f64x2_replace_lane;
    binary i8 vector i8x16_eq;
    binary i8 vector i8x16_ne;
    binary i8 vector i8x16_lt_s;
    binary u8 vector i8x16_lt_u;
    binary i8 vector i8x16_gt_s;
    binary u8 vector i8x16_gt_u;
    binary i8 vector i8x16_le_s;
    binary u8 vector i8x16_le_u;
    binary i8 vector i8x16_ge_s;
    binary u8 vector i8x16_ge_u;
    binary i16 vector i16x8_eq;
    binary i16 vector i16x8_ne;
    binary i16 vector i16x8_lt_s;
    binary u16 vector i16x8_lt_u;
    binary i16 vector i16x8_gt_s;
    binary u16 vector i16x8_gt_u;
    binary i16 vector i16x8_le_s;
    binary u16 vector i16x8_le_u;
    binary i16 vector i16x8_ge_s;
    binary u16 vector i16x8_ge_u;
    binary i32 vector i32x4_eq;
    binary i32 vector i32x4_ne;
    binary i32 vector i32x4_lt_s;
    binary u32 vector i32x4_lt_u;
    binary i32 vector i32x4_gt_s;
    binary u32 vector i32x4_gt_u;
    binary i32 vector i32x4_le_s;
    binary u32 vector i32x4_le_u;
    binary i32 vector i32x4_ge_s;
    binary u32 vector i32x4_ge_u;
    binary i64 vector i64x2_eq;
    binary i64 vector i64x2_ne;
    binary i64 vector i64x2_lt_s;
    binary i64 vector i64x2_gt_s;
    binary i64 vector i64x2_le_s;
    binary i64 vector i64x2_ge_s;
    binary f32 vector f32x4_eq;
    binary f32 vector f32x4_ne;
    binary f32 vector f32x4_lt;
    binary f32 vector f32x4_gt;
    binary f32 vector f32x4_le;
    binary f32 vector f32x4_ge;
    binary f64 vector f64x2_eq;
    binary f64 vector f64x2_ne;
    binary f64 vector f64x2_lt;
    binary f64 vector f64x2_gt;
    binary f64 vector f64x2_le;
    binary f64 vector f64x2_ge;
    unary u64 vector v128_not;
    binary u64 vector v128_and;
    binary u64 vector v128_andnot;
    binary u64 vector v128_or;
    binary u64 vector v128_xor;
    ternary u64 vector v128_bitselect;
    unary u64 vector v128_any_true;
    unary i8 vector i8x16_abs;
    unary i8 vector i8x16_neg;
    unary u8 vector i8x16_popcnt;
    unary i8 vector i8x16_all_true;
    unary i8 vector i8x16_bitmask;
    binary i16 vector i8x16_narrow_i16x8_s;
    binary i16 vector i8x16_narrow_i16x8_u;
    binary i8 vector i8x16_shl;
    binary i8 vector i8x16_shr_s;
    binary u8 vector i8x16_shr_u;
    binary i8 vector i8x16_add;
    binary i8 vector i8x16_add_sat_s;
    binary u8 vector i8x16_add_sat_u;
    binary i8 vector i8x16_sub;
    binary i8 vector i8x16_sub_sat_s;
    binary u8 vector i8x16_sub_sat_u;
    binary i8 vector i8x16_min_s;
    binary u8 vector i8x16_min_u;
    binary i8 vector i8x16_max_s;
    binary u8 vector i8x16_max_u;
    binary u8 vector i8x16_avgr_u;
    unary i8 vector i16x8_extadd_pairwise_i8x16_s;
    unary u8 vector i16x8_extadd_pairwise_i8x16_u;
    unary i16 vector i16x8_abs;
    unary i16 vector i16x8_neg;
    binary i16 vector i16x8_q15mulr_sat_s;
    unary i16 vector i16x8_all_true;
    unary i16 vector i16x8_bitmask;
    binary i32 vector i16x8_narrow_i32x4_s;
    binary i32 vector i16x8_narrow_i32x4_u;
    unary i8 vector i16x8_extend_low_i8x16_s;
    unary i8 vector i16x8_extend_high_i8x16_s;
    unary u8 vector i16x8_extend_low_i8x16_u;
    unary u8 vector i16x8_extend_high_i8x16_u;
    binary i16 vector i16x8_shl;
    binary i16 vector i16x8_shr_s;
    binary u16 vector i16x8_shr_u;
    binary i16 vector i16x8_add;
    binary i16 vector i16x8_add_sat_s;
    binary u16 vector i16x8_add_sat_u;
    binary i16 vector i16x8_sub;
    binary i16 vector i16x8_sub_sat_s;
    binary u16 vector i16x8_sub_sat_u;
    binary i16 vector i16x8_mul;
    binary i16 vector i16x8_min_s;
    binary u16 vector i16x8_min_u;
    binary i16 vector i16x8_max_s;
    binary u16 vector i16x8_max_u;
    binary u16 vector i16x8_avgr_u;
    binary i8 vector i16x8_extmul_low_i8x16_s;
    binary i8 vector i16x8_extmul_high_i8x16_s;
    binary u8 vector i16x8_extmul_low_i8x16_u;
    binary u8 vector i16x8_extmul_high_i8x16_u;
    unary i16 vector i32x4_extadd_pairwise_i16x8_s;
    unary u16 vector i32x4_extadd_pairwise_i16x8_u;
    unary i32 vector i32x4_abs;
    unary i32 vector i32x4_neg;
    unary i32 vector i32x4_all_true;
    unary i32 vector i32x4_bitmask;
    unary i16 vector i32x4_extend_low_i16x8_s;
    unary i16 vector i32x4_extend_high_i16x8_s;
    unary u16 vector i32x4_extend_low_i16x8_u;
    unary u16 vector i32x4_extend_high_i16x8_u;
    binary i32 vector i32x4_shl;
    binary i32 vector i32x4_shr_s;
    binary u32 vector i32x4_shr_u;
    binary i32 vector i32x4_add;
    binary i32 vector i32x4_sub;
    binary i32 vector i32x4_mul;
    binary i32 vector i32x4_min_s;
    binary u32 vector i32x4_min_u;
    binary i32 vector i32x4_max_s;
    binary u32 vector i32x4_max_u;
    binary i16 vector i32x4_dot_i16x8_s;
    binary i16 vector i32x4_extmul_low_i16x8_s;
    binary i16 vector i32x4_extmul_high_i16x8_s;
    binary u16 vector i32x4_extmul_low_i16x8_u;
    binary u16 vector i32x4_extmul_high_i16x8_u;
    unary i64 vector i64x2_abs;
    unary i64 vector i64x2_neg;
    unary i64 vector i64x2_all_true;
    unary i64 vector i64x2_bitmask;
    unary i32 vector i64x2_extend_low_i32x4_s;
    unary i32 vector i64x2_extend_high_i32x4_s;
    unary u32 vector i64x2_extend_low_i32x4_u;
    unary u32 vector i64x2_extend_high_i32x4_u;
    binary i64 vector i64x2_shl;
    binary i64 vector i64x2_shr_s;
    binary u64 vector i64x2_shr_u;
    binary i64 vector i64x2_add;
    binary i64 vector i64x2_sub;
    binary i64 vector i64x2_mul;
    binary i32 vector i64x2_extmul_low_i32x4_s;
    binary i32 vector i64x2_extmul_high_i32x4_s;
    binary u32 vector i64x2_extmul_low_i32x4_u;
    binary u32 vector i64x2_extmul_high_i32x4_u;
    unary f32 vector f32x4_ceil;
    unary f32 vector f32x4_floor;
    unary f32 vector f32x4_trunc;
    unary f32 vector f32x4_nearest;
    unary f32 vector f32x4_abs;
    unary f32 vector f32x4_neg;
    unary f32 vector f32x4_sqrt;
    binary f32 vector f32x4_add;
    binary f32 vector f32x4_sub;
    binary f32 vector f32x4_mul;
    binary f32 vector f32x4_div;
    binary f32 vector f32x4_min;
    binary f32 vector f32x4_max;
    binary f32 vector f32x4_pmin;
    binary f32 vector f32x4_pmax;
    unary f64 vector f64x2_ceil;
    unary f64 vector f64x2_floor;
    unary f64 vector f64x2_trunc;
    unary f64 vector f64x2_nearest;
    unary f64 vector f64x2_abs;
    unary f64 vector f64x2_neg;
    unary f64 vector f64x2_sqrt;
    binary f64 vector f64x2_add;
    binary f64 vector f64x2_sub;
    binary f64 vector f64x2_mul;
    binary f64 vector f64x2_div;
    binary f64 vector f64x2_min;
    binary f64 vector f64x2_max;
    binary f64 vector f64x2_pmin;
    binary f64 vector f64x2_pmax;
    unary f32 vector i32x4_trunc_sat_f32x4_s;
    unary f32 vector i32x4_trunc_sat_f32x4_u;
    unary i32 vector f32x4_convert_i32x4_s;
    unary u32 vector f32x4_convert_i32x4_u;
    unary f64 vector i32x4_trunc_sat_f64x2_s_zero;
    unary f64 vector i32x4_trunc_sat_f64x2_u_zero;
    unary i32 vector f64x2_convert_low_i32x4_s;
    unary u32 vector f64x2_convert_low_i32x4_u;
    unary f64 vector f32x4_demote_f64x2_zero;
    unary f32 vector f64x2_promote_low_f32x4;
}
