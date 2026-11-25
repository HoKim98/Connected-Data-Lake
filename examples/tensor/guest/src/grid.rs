//! The grid works: each workload over its element types, shapes and sizes
//! from one element to past the last-level cache, from a 64-byte boundary
//! and one element past it, once and a thousand times in a row, and the
//! network workloads in their stages.
//!
//! Each extent and seed arrives at run time through [`arrive`], each input
//! lives in the state the first run of its work builds from the seed, and
//! each work answers its result to the benchmarker, so every engine computes
//! the whole work over the same values. The thousand runs of a reduction
//! chain through their results, so each run reads what the run before it
//! answered.

use alloc::{boxed::Box, vec, vec::Vec};
use core::{
    array, ptr,
    sync::atomic::{AtomicPtr, Ordering},
};

use wasm_direct_core::{
    export,
    math::{
        attention::{KeyValue, KvCache},
        consts::{
            CUBE_RANK, HYPERCUBE_RANK, HYPERCUBE_REVERSE, MATRIX_RANK,
            NN_CLASSES, NN_SCALE, TILE_EDGE,
        },
        elementary::{Powers, SquareRoots},
        neural::silu,
        op::{self, code},
        sampling::argmax,
        shape::{Matrix, Runtime},
        tensor::{self, Matmul, Product, Tensor},
    },
    result::Result,
};

use crate::{
    consts::{
        ALIGN, ATTENTION_HEADS, ATTENTION_QUERIES, GRID_LEFT, GRID_LEVELS,
        GRID_RIGHT, GRID_SCALE, GRID_SEED, HIDDEN_PER_WIDTH, LEVEL_PERIOD,
        REPEAT, WEIGHT_PERIOD,
    },
    elementary,
};

/// A matrix of the grid over storage `B`, both extents known at run time.
type View<T, B> = Tensor<MATRIX_RANK, T, B, Matrix<Runtime, Runtime>>;

/// The word every arriving value joins.
static ZERO: usize = 0;

/// An element type of the grid.
trait Element: Product {
    /// Answers the small value `value`.
    fn small(value: u8) -> Self;

    /// Answers the bits of this value as an answer word.
    fn bits(self) -> u64;
}

impl Element for i32 {
    fn small(value: u8) -> Self {
        value.into()
    }

    fn bits(self) -> u64 {
        self.cast_unsigned().into()
    }
}

impl Element for i64 {
    fn small(value: u8) -> Self {
        value.into()
    }

    fn bits(self) -> u64 {
        self.cast_unsigned()
    }
}

impl Element for f32 {
    fn small(value: u8) -> Self {
        value.into()
    }

    fn bits(self) -> u64 {
        self.to_bits().into()
    }
}

impl Element for f64 {
    fn small(value: u8) -> Self {
        value.into()
    }

    fn bits(self) -> u64 {
        self.to_bits()
    }
}

/// Elements from a 64-byte boundary of a vector, and `ALIGN` more.
struct Block<T> {
    values: Vec<T>,
    skip: usize,
}

impl<T: Copy + Default> Block<T> {
    /// A block of `count` elements whose element `i` from the boundary is
    /// `value(i)`.
    fn new(count: usize, value: impl Fn(usize) -> T) -> Self {
        let mut values = vec![T::default(); count + 2 * ALIGN];
        let skip = values.as_ptr().align_offset(ALIGN);
        for (index, slot) in values[skip..].iter_mut().enumerate() {
            *slot = value(index);
        }
        Self { values, skip }
    }

    /// Answers `count` elements `skew` elements past the boundary.
    fn view(&mut self, skew: usize, count: usize) -> &mut [T] {
        &mut self.values[self.skip + skew..][..count]
    }
}

/// The state of one grid work, built at its first run.
struct Row(AtomicPtr<u8>);

impl Row {
    /// A row whose state the first run builds.
    const fn new() -> Self {
        Self(AtomicPtr::new(ptr::null_mut()))
    }

    /// Answers the state of this row, `build` making it at the first run.
    fn state<T>(&self, build: impl FnOnce() -> T) -> *mut T {
        let mut state = self.0.load(Ordering::Relaxed).cast::<T>();
        if state.is_null() {
            state = Box::into_raw(Box::new(build()));
            self.0.store(state.cast(), Ordering::Relaxed);
        }
        state
    }
}

/// Answers `value` joined with a volatile read of a zero word, so no compile
/// step knows it.
#[inline(always)]
fn arrive(value: usize) -> usize {
    // SAFETY: `ZERO` is an initialized, aligned word for the whole run.
    value ^ unsafe { ptr::read_volatile(&raw const ZERO) }
}

/// Answers `i mod period` counted from the seed.
fn periodic(index: usize, period: u8) -> u8 {
    let step = index.wrapping_add(arrive(GRID_SEED)) % usize::from(period);
    u8::try_from(step).unwrap_or_default()
}

/// Answers the periodic block of `count` elements.
fn block<T: Element>(count: usize, period: u8) -> Block<T> {
    Block::new(count, |index| T::small(periodic(index, period)))
}

/// Answers the binary32 block of `count` levels: `i mod period` times
/// `scale`, less `offset`.
fn levels(count: usize, period: u8, scale: f32, offset: f32) -> Block<f32> {
    Block::new(count, |index| {
        f32::from(periodic(index, period)) * scale - offset
    })
}

/// Answers `value` as an answer word.
fn answer(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

/// Writes the product of an `m` by `k` and a `k` by `n` matrix `times`
/// times, `skew` elements past the block boundaries, and answers the last
/// element of the product.
fn multiply<T: Element>(
    [m, k, n]: [usize; 3],
    skew: usize,
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || {
        let output = block::<T>(m * n, 1);
        [block(m * k, GRID_LEFT), block(k * n, GRID_RIGHT), output]
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let [a, b, c] = unsafe { &mut *row.state(build) };
    let left = View::new(&*a.view(skew, m * k), &[m, k])?;
    let right = View::new(&*b.view(skew, k * n), &[k, n])?;
    let mut output = View::new(c.view(skew, m * n), &[m, n])?;
    for _ in 0..times {
        Matmul::<TILE_EDGE>::product(&left, &right, &mut output)?;
    }
    Some(output.as_slice().last().map_or(0, |&last| last.bits()))
}

/// Answers the BF16 tensor of `extents` whose element `i` is `i mod period`
/// counted from the seed, times `scale`.
fn brain(extents: &[usize], period: u8, scale: f32) -> op::Tensor {
    let count = extents.iter().product::<usize>();
    let bytes = (0..count).flat_map(|index| {
        let value = f32::from(periodic(index, period)) * scale;
        u16::try_from(value.to_bits() >> 16)
            .unwrap_or_default()
            .to_le_bytes()
    });
    op::Tensor::from_bytes(code::BF16, extents, &bytes.collect::<Vec<_>>())
}

/// Writes `x · weightᵀ` of an `m` by `k` BF16 input and an `n` by `k` BF16
/// weight, stored `[out, in]` as `nn.Linear` stores it, into an `m` by `n`
/// binary32 output through `op::linear` `times` times, and answers the last
/// element of the output.
fn linear([m, k, n]: [usize; 3], times: usize, row: &Row) -> Option<u64> {
    let build = || {
        let output = op::Tensor::new(code::F32, &[m, n]);
        let weight = brain(&[n, k], GRID_RIGHT, GRID_SCALE);
        [brain(&[m, k], GRID_LEFT, 1.0), weight, output]
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let [x, weight, y] = unsafe { &mut *row.state(build) };
    for _ in 0..times {
        op::linear(y.out(), x.view(), weight.view(), None).ok()?;
    }
    let last = y.bytes().last_chunk::<4>()?;
    Some(u64::from(u32::from_le_bytes(*last)))
}

/// Writes `left * scale + right` over `count` elements `times` times,
/// `skew` elements past the block boundaries, and answers the last element.
fn fuse<T: Element>(
    [count]: [usize; 1],
    skew: usize,
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || {
        let output = block(count, 1);
        [block(count, GRID_LEFT), block(count, GRID_RIGHT), output]
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let [a, b, c] = unsafe { &mut *row.state(build) };
    let scale = T::small(GRID_RIGHT);
    let left = Tensor::<1, T, _>::new(&*a.view(skew, count), &[count])?;
    let right = Tensor::<1, T, _>::new(&*b.view(skew, count), &[count])?;
    let mut output = Tensor::<1, T, _>::new(c.view(skew, count), &[count])?;
    for _ in 0..times {
        left.zip_into(&right, &mut output, |&x, &y| x * scale + y)?;
    }
    Some(output.as_slice().last().map_or(0, |&last| last.bits()))
}

/// Answers the dot product of `count` elements `skew` elements past the
/// block boundaries, summed `times` times in a row.
fn product<T: Element>(
    [count]: [usize; 1],
    skew: usize,
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || [block(count, GRID_LEFT), block(count, GRID_RIGHT)];
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let [a, b] = unsafe { &mut *row.state(build) };
    let left = Tensor::<1, T, _>::new(&*a.view(skew, count), &[count])?;
    let right = Tensor::<1, T, _>::new(&*b.view(skew, count), &[count])?;
    let mut sum = T::default();
    for _ in 0..times {
        sum = tensor::product(&left, &right, Some(sum))?;
    }
    Some(sum.bits())
}

/// Answers the sum of a cube of edge `edge` `skew` elements past the block
/// boundary, summed `times` times in a row.
fn cube<T: Element>(
    [edge]: [usize; 1],
    skew: usize,
    times: usize,
    row: &Row,
) -> Option<u64> {
    let count = edge * edge * edge;
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let a = unsafe { &mut *row.state(|| block(count, GRID_LEFT)) };
    let dimensions = [edge; CUBE_RANK];
    let cube =
        Tensor::<CUBE_RANK, T, _>::new(&*a.view(skew, count), &dimensions)?;
    let mut sum = T::default();
    for _ in 0..times {
        sum = tensor::sum(&cube, Some(sum))?;
    }
    Some(sum.bits())
}

/// Answers the sum of a hypercube of edge `edge` read with its axes
/// reversed, `skew` elements past the block boundary, summed `times` times
/// in a row.
fn hypercube<T: Element>(
    [edge]: [usize; 1],
    skew: usize,
    times: usize,
    row: &Row,
) -> Option<u64> {
    let count = edge * edge * edge * edge;
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let a = unsafe { &mut *row.state(|| block(count, GRID_LEFT)) };
    let dimensions = [edge; HYPERCUBE_RANK];
    let hypercube = Tensor::<HYPERCUBE_RANK, T, _>::new(
        &*a.view(skew, count),
        &dimensions,
    )?;
    let reversed = hypercube.permute(&HYPERCUBE_REVERSE)?;
    let mut sum = T::default();
    for _ in 0..times {
        sum = tensor::sum(&reversed, Some(sum))?;
    }
    Some(sum.bits())
}

/// One stage of a residual SwiGLU block.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Stage {
    /// The gate projection.
    Gate,
    /// The up projection.
    Up,
    /// The SiLU of the gate times the up projection.
    Silu,
    /// The down projection.
    Down,
    /// The classification head.
    Head,
    /// Every stage, the residual and the class of each token.
    Whole,
}

/// The weights, inputs and outputs of one SwiGLU block.
struct Layer {
    gate: Block<f32>,
    up: Block<f32>,
    down: Block<f32>,
    head: Block<f32>,
    input: Block<f32>,
    gated: Block<f32>,
    expanded: Block<f32>,
    hidden: Block<f32>,
    residual: Block<f32>,
    logits: Block<f32>,
}

/// Writes the product of `rows` by `depth` elements of `input` and `depth`
/// by `columns` elements of `weights` into `output`.
fn project(
    input: &mut Block<f32>,
    weights: &mut Block<f32>,
    output: &mut Block<f32>,
    [rows, depth, columns]: [usize; 3],
) -> Option<()> {
    let input = View::new(&*input.view(0, rows * depth), &[rows, depth])?;
    let weights =
        View::new(&*weights.view(0, depth * columns), &[depth, columns])?;
    let mut output =
        View::new(output.view(0, rows * columns), &[rows, columns])?;
    Matmul::<TILE_EDGE>::product(&input, &weights, &mut output)
}

/// Runs `stage` of a SwiGLU block of `width` by `HIDDEN_PER_WIDTH` times
/// `width` over `tokens` tokens `times` times, and answers the bits of the
/// last output element, or the sum of the classes of the whole block.
fn swiglu(
    stage: Stage,
    [tokens, width]: [usize; 2],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let hidden = HIDDEN_PER_WIDTH * width;
    let weights = |count| levels(count, WEIGHT_PERIOD, NN_SCALE, NN_SCALE);
    let activations = |count| levels(count, LEVEL_PERIOD, NN_SCALE, 0.0);
    let build = || Layer {
        gate: weights(width * hidden),
        up: weights(width * hidden),
        down: weights(hidden * width),
        head: weights(width * NN_CLASSES),
        input: activations(tokens * width),
        gated: activations(tokens * hidden),
        expanded: activations(tokens * hidden),
        hidden: activations(tokens * hidden),
        residual: activations(tokens * width),
        logits: activations(tokens * NN_CLASSES),
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let layer = unsafe { &mut *row.state(build) };
    let Layer {
        gate,
        up,
        down,
        head,
        input,
        gated,
        expanded,
        hidden: product,
        residual,
        logits,
    } = layer;
    let (wide, narrow) = ([tokens, width, hidden], [tokens, hidden, width]);
    let mut classes = 0;
    for _ in 0..times {
        if matches!(stage, Stage::Gate | Stage::Whole) {
            project(input, gate, gated, wide)?;
        }
        if matches!(stage, Stage::Up | Stage::Whole) {
            project(input, up, expanded, wide)?;
        }
        if matches!(stage, Stage::Silu | Stage::Whole) {
            let count = tokens * hidden;
            let pairs =
                gated.view(0, count).iter().zip(&*expanded.view(0, count));
            for (value, (&g, &u)) in
                product.view(0, count).iter_mut().zip(pairs)
            {
                *value = silu(g, elementary::exp) * u;
            }
        }
        if matches!(stage, Stage::Down | Stage::Whole) {
            project(product, down, residual, narrow)?;
        }
        if stage == Stage::Whole {
            let count = tokens * width;
            let inputs = input.view(0, count);
            for (value, &x) in residual.view(0, count).iter_mut().zip(&*inputs)
            {
                *value += x;
            }
        }
        if matches!(stage, Stage::Head | Stage::Whole) {
            project(residual, head, logits, [tokens, width, NN_CLASSES])?;
        }
        if stage == Stage::Whole {
            let logits = logits.view(0, tokens * NN_CLASSES);
            classes +=
                logits.chunks(NN_CLASSES).filter_map(argmax).sum::<usize>();
        }
    }
    let last = match stage {
        Stage::Gate => gated.view(0, tokens * hidden).last(),
        Stage::Up => expanded.view(0, tokens * hidden).last(),
        Stage::Silu => product.view(0, tokens * hidden).last(),
        Stage::Down => residual.view(0, tokens * width).last(),
        Stage::Head => logits.view(0, tokens * NN_CLASSES).last(),
        Stage::Whole => return Some(answer(classes)),
    };
    last.map(|last| last.to_bits().into())
}

/// The cache, the tokens and the query heads of one attention work.
struct Attention<const WIDTH: usize> {
    cache: KvCache<
        ATTENTION_HEADS,
        WIDTH,
        f32,
        &'static mut [KeyValue<ATTENTION_HEADS, WIDTH>],
    >,
    tokens: Vec<KeyValue<ATTENTION_HEADS, WIDTH>>,
    query: [[f32; WIDTH]; ATTENTION_QUERIES],
}

/// Answers the level of `index` from the seed.
fn level(index: usize) -> f32 {
    f32::from(periodic(index, LEVEL_PERIOD)) * NN_SCALE
}

/// Runs the decode step of the last of `tokens` tokens over the cached
/// others, or the prefill of every token when `prefill` holds, `times`
/// times, and answers the bits of the sum of every attended output.
fn attend<const WIDTH: usize>(
    prefill: bool,
    [tokens]: [usize; 1],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || {
        let token = |index: usize| KeyValue {
            key: array::from_fn(|head| {
                array::from_fn(|column| level(index + head + column))
            }),
            value: array::from_fn(|head| {
                array::from_fn(|column| level(index + 2 * head + column))
            }),
        };
        let tokens: Vec<KeyValue<ATTENTION_HEADS, WIDTH>> =
            (0..tokens).map(token).collect();
        let storage = Box::leak(tokens.clone().into_boxed_slice());
        let query = array::from_fn(|head| {
            array::from_fn(|column| level(head + column + 1))
        });
        Attention {
            cache: KvCache::new(storage),
            tokens,
            query,
        }
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Attention {
        cache,
        tokens: all,
        query,
    } = unsafe { &mut *row.state(build) };
    let mut sum = 0.0;
    for _ in 0..times {
        let kept = cache.len().min(if prefill { 0 } else { tokens - 1 });
        cache.truncate(kept)?;
        for (index, &token) in all.iter().enumerate().skip(kept) {
            cache.push(token)?;
            if prefill || index + 1 == tokens {
                let output = cache.attend(query, NN_SCALE, elementary::exp)?;
                sum += output.iter().flatten().sum::<f32>();
            }
        }
    }
    Some(sum.to_bits().into())
}

/// Writes `function` of `count` levels `times` times and answers the bits
/// of the last value.
fn transcend(
    function: impl Fn(f32) -> f32,
    [count]: [usize; 1],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let input = || levels(count, GRID_LEVELS, GRID_SCALE, 0.0);
    let build = || [input(), levels(count, 1, GRID_SCALE, 0.0)];
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let [input, output] = unsafe { &mut *row.state(build) };
    let (input, output) = (input.view(0, count), output.view(0, count));
    for _ in 0..times {
        for (value, &x) in output.iter_mut().zip(&*input) {
            *value = function(x);
        }
    }
    output.last().map(|last| last.to_bits().into())
}

/// Writes `function` over the slice of `count` levels `times` times and
/// answers the bits of the last value.
fn mapped(
    function: impl Fn(&mut [f32], &[f32]),
    [count]: [usize; 1],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let input = || levels(count, GRID_LEVELS, GRID_SCALE, 0.0);
    let build = || [input(), levels(count, 1, GRID_SCALE, 0.0)];
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let [input, output] = unsafe { &mut *row.state(build) };
    let (input, output) = (input.view(0, count), output.view(0, count));
    for _ in 0..times {
        function(output, input);
    }
    output.last().map(|last| last.to_bits().into())
}

/// Publishes the works of `$kernel` named `$name` over the four element
/// types: from the boundary and one element past it, at every extent once
/// and at each extent before the semicolon a thousand times.
macro_rules! typed {
    ($kernel:ident $name:literal: $($size:literal $extent:expr),+; $($last:literal $most:expr),+) => {
        $(
            typed!(@ $kernel $name $size $extent, 1, "");
            typed!(@ $kernel $name $size $extent, REPEAT, "_1000_x");
        )+
        $(typed!(@ $kernel $name $last $most, 1, "");)+
    };
    (@ $kernel:ident $name:literal $size:literal $extent:expr, $times:expr, $suffix:literal) => {
        typed!(@@ $kernel $name $size $extent, $times, $suffix:
            i32 "i_32", i64 "i_64", f32 "f_32", f64 "f_64");
    };
    (@@ $kernel:ident $name:literal $size:literal $extent:expr, $times:expr, $suffix:literal: $($ty:ident $type:literal),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat($name, "_", $type, "_aligned_", $size, $suffix)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = $extent.map(arrive);
            let answer = $kernel::<$ty>(extent, arrive(0), arrive($times), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat($name, "_", $type, "_unaligned_", $size, $suffix)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = $extent.map(arrive);
            let answer = $kernel::<$ty>(extent, arrive(1), arrive($times), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }
    )+};
}

/// Publishes the stage works of the SwiGLU block at each token count and
/// width, once and, before the semicolon, a thousand times.
macro_rules! stages {
    ($($size:literal $extent:expr),+; $($last:literal $most:expr),+) => {
        $(
            stages!(@ $size $extent, 1, "");
            stages!(@ $size $extent, REPEAT, "_1000_x");
        )+
        $(stages!(@ $last $most, 1, "");)+
    };
    (@ $size:literal $extent:expr, $times:expr, $suffix:literal) => {
        stages!(@@ $size $extent, $times, $suffix: Gate "gate", Up "up",
            Silu "silu", Down "down", Head "head", Whole "whole");
    };
    (@@ $size:literal $extent:expr, $times:expr, $suffix:literal: $($stage:ident $name:literal),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat("swiglu_", $name, "_", $size, $suffix)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = $extent.map(arrive);
            let answer = swiglu(Stage::$stage, extent, arrive($times), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }
    )+};
}

/// Publishes the attention works of each kind and head width at each token
/// count, once and, before the semicolon, a thousand times.
macro_rules! attentions {
    ($kinds:tt: $($size:literal $extent:expr),*; $($last:literal $most:expr),+) => {
        $(
            attentions!(@ $kinds $size $extent, 1, "");
            attentions!(@ $kinds $size $extent, REPEAT, "_1000_x");
        )*
        $(attentions!(@ $kinds $last $most, 1, "");)+
    };
    (@ [$($prefill:literal $kind:literal),+] $size:literal $extent:expr, $times:expr, $suffix:literal) => {$(
        attentions!(@@ $prefill $kind 8 $size $extent, $times, $suffix);
        attentions!(@@ $prefill $kind 64 $size $extent, $times, $suffix);
    )+};
    (@@ $prefill:literal $kind:literal $width:literal $size:literal $extent:expr, $times:expr, $suffix:literal) => {
        #[export(namespace = "tensor")]
        pub async fn ${concat("attention_", $kind, "_", $width, "_", $size, $suffix)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = $extent.map(arrive);
            let answer = attend::<$width>($prefill, extent, arrive($times), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }
    };
}

/// Publishes the works of each transcendental at each count, once and,
/// before the semicolon, a thousand times: the power, raising each element
/// to itself, and the square root through the slice operations of the math
/// module over the whole slice, every other one element by element.
macro_rules! functions {
    ($($size:literal $extent:expr),+; $($last:literal $most:expr),+) => {
        $(
            functions!(@ $size $extent, 1, "");
            functions!(@ $size $extent, REPEAT, "_1000_x");
        )+
        $(functions!(@ $last $most, 1, "");)+
    };
    (@ $size:literal $extent:expr, $times:expr, $suffix:literal) => {
        functions!(@@ $size $extent, $times, $suffix:
            "exp" transcend elementary::exp,
            "pow" mapped |to, from| f32::powers(to, from, from),
            "sin" transcend elementary::sin,
            "cos" transcend elementary::cos,
            "sqrt" mapped f32::square_roots,
            "combined" transcend elementary::combined);
    };
    (@@ $size:literal $extent:expr, $times:expr, $suffix:literal: $($name:literal $kernel:ident $function:expr),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat("elementary_", $name, "_", $size, $suffix)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = $extent.map(arrive);
            let answer = $kernel($function, extent, arrive($times), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }
    )+};
}

typed! { multiply "matmul":
    "square_1" [1, 1, 1], "square_7" [7, 7, 7], "square_8" [8, 8, 8],
    "square_32" [32, 32, 32], "tall_8" [32, 8, 2], "tall_32" [128, 32, 8],
    "wide_8" [2, 8, 32], "wide_32" [8, 32, 128], "vector_7" [7, 7, 1],
    "vector_8" [8, 8, 1], "vector_32" [32, 32, 1];
    "square_100" [100, 100, 100], "square_128" [128, 128, 128],
    "square_512" [512, 512, 512], "tall_100" [400, 100, 25],
    "tall_128" [512, 128, 32], "tall_512" [2048, 512, 128],
    "wide_100" [25, 100, 400], "wide_128" [32, 128, 512],
    "wide_512" [128, 512, 2048], "vector_100" [100, 100, 1],
    "vector_128" [128, 128, 1], "vector_512" [512, 512, 1],
    "vector_2048" [2048, 2048, 1]
}

/// Publishes the works of the linear layer over BF16 at each row count and
/// projection of Qwen2.5-0.5B: one row (a decode step) and 512 rows (a
/// prefill), the attention, the up and the down projection, and one row of
/// its head over the vocabulary, and one row of the up and the down
/// projection of Llama-3.1-8B, whose weights pass every cache.
macro_rules! linears {
    ($($size:literal $extent:expr),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat("linear_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = $extent.map(arrive);
            let answer = linear(extent, arrive(1), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }
    )+};
}

linears! {
    "1_896_896" [1, 896, 896], "1_896_4864" [1, 896, 4_864],
    "1_4864_896" [1, 4_864, 896], "512_896_896" [512, 896, 896],
    "512_896_4864" [512, 896, 4_864], "512_4864_896" [512, 4_864, 896],
    "1_896_151936" [1, 896, 151_936], "1_4096_14336" [1, 4_096, 14_336],
    "1_14336_4096" [1, 14_336, 4_096]
}

typed! { fuse "fused":
    0 [0], 1 [1], 8 [8], 13 [13], 64 [64], 100 [100], 1000 [1_000],
    4096 [4_096], 16384 [16_384], 262144 [262_144]; 4194304 [4_194_304]
}

typed! { product "dot":
    0 [0], 1 [1], 8 [8], 13 [13], 64 [64], 100 [100], 1000 [1_000],
    4096 [4_096], 16384 [16_384], 262144 [262_144]; 4194304 [4_194_304]
}

typed! { cube "cube":
    1 [1], 2 [2], 7 [7], 8 [8], 16 [16], 26 [26], 64 [64]; 161 [161]
}

typed! { hypercube "hypercube":
    1 [1], 2 [2], 3 [3], 8 [8], 11 [11], 16 [16], 23 [23]; 45 [45]
}

stages! {
    "1_16" [1, 16], "1_64" [1, 64];
    "16_16" [16, 16], "16_64" [16, 64], "1_100" [1, 100], "16_100" [16, 100],
    "1_256" [1, 256], "16_256" [16, 256], "1_1024" [1, 1_024],
    "16_1024" [16, 1_024]
}

attentions! { [false "decode", true "prefill"]:
    1 [1], 8 [8], 32 [32]; 100 [100], 512 [512]
}

attentions! { [false "decode"]: ; 4096 [4_096] }

functions! {
    1 [1], 8 [8], 13 [13], 100 [100], 1000 [1_000], 4096 [4_096];
    262144 [262_144]
}
