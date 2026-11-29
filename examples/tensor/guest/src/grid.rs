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
    math::dense::{
        Cats, Copies, Layers, Layout, Maps, Operand, Products, Zips,
        consts::{
            Binary, Code, Pairing, Pooling, Rounding, Status, Summation, Unary,
            Width,
        },
    },
    math::{math::Tolerance, matrix::Sum},
    result::Result,
};

use crate::{
    consts::{
        ALIGN, ATTENTION_HEADS, ATTENTION_QUERIES, ATTENTION_SCALE, E8M0_ONE,
        EMBEDDING_STEP, F32_ZERO, GATE_ALPHA, GATE_LIMIT, GRID_LEFT,
        GRID_LEVELS, GRID_RIGHT, GRID_SCALE, GRID_SEED, HIDDEN_PER_WIDTH,
        LEVEL_PERIOD, LLAMA3_BASE, LLAMA3_DIM, LLAMA3_FACTOR, LLAMA3_HIGH,
        LLAMA3_LOW, LLAMA3_ORIGINAL, MXFP4_BLOCK, NN_CLASSES, NN_SCALE, REPEAT,
        RMS_EPSILON, ROTARY_BASE, WEIGHT_PERIOD, YARN_BASE, YARN_DIM,
        YARN_FACTOR, YARN_HIGH, YARN_LOW,
    },
    elementary,
    kernels::{self, Scalar},
    network::{self, Cache, Token},
};

/// The word every arriving value joins.
static ZERO: usize = 0;

/// An element type of the grid.
trait Element: Scalar {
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
    let output = c.view(skew, m * n);
    for _ in 0..times {
        kernels::matmul(
            [m, k, n],
            a.view(skew, m * k),
            b.view(skew, k * n),
            output,
        );
    }
    Some(output.last().map_or(0, |&last| last.bits()))
}

/// Answers the BF16 bits of `count` elements whose element `i` is
/// `i mod period` counted from the seed, times `scale`.
fn brain(count: usize, period: u8, scale: f32) -> Vec<u16> {
    (0..count)
        .map(|index| {
            let value = f32::from(periodic(index, period)) * scale;
            u16::try_from(value.to_bits() >> 16).unwrap_or_default()
        })
        .collect()
}

/// The BF16 input and weight and the binary32 output of one linear work.
struct Linear {
    x: Vec<u16>,
    weight: Vec<u16>,
    y: Vec<f32>,
}

/// Writes `x · weightᵀ` of an `m` by `k` BF16 input and an `n` by `k` BF16
/// weight, stored `[out, in]` as `nn.Linear` stores it, into an `m` by `n`
/// binary32 output through the product of the dense set summed as
/// `SUMMATION` names `times` times, and answers the last element of the
/// output.
fn linear<const SUMMATION: Summation>(
    [m, k, n]: [usize; 3],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || Linear {
        x: brain(m * k, GRID_LEFT, 1.0),
        weight: brain(n * k, GRID_RIGHT, GRID_SCALE),
        y: vec![0.0; m * n],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Linear { x, weight, y } = unsafe { &mut *row.state(build) };
    let (depth, width) = (isize::try_from(k).ok()?, isize::try_from(n).ok()?);
    let a = kernels::view(kernels::at(x), Code::Bf16, &[m, k], &[depth, 1]);
    let at = kernels::at(weight);
    let b = kernels::view(at, Code::Bf16, &[k, n], &[1, depth]);
    let to = kernels::at_mut(y);
    let out = kernels::view(to, Code::F32, &[m, n], &[width, 1]);
    for _ in 0..times {
        let done = Products::<SUMMATION>::gemm(out, a, b, None, 1.0);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|last| last.to_bits().into())
}

/// The BF16 inputs and output of one element work.
struct Elements {
    a: Vec<u16>,
    b: Vec<u16>,
    y: Vec<u16>,
}

/// Writes `OP` of two rows of `count` BF16 elements into a row of BF16
/// through the zip of the dense set `times` times, as the residual sum and
/// the gated product of a decoder layer write them, and answers the last
/// element of the output.
fn zipped<const OP: Binary>(
    [count]: [usize; 1],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || Elements {
        a: brain(count, GRID_LEFT, 1.0),
        b: brain(count, GRID_RIGHT, GRID_SCALE),
        y: vec![0; count],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Elements { a, b, y } = unsafe { &mut *row.state(build) };
    let a = kernels::view(kernels::at(a), Code::Bf16, &[count], &[1]);
    let b = kernels::view(kernels::at(b), Code::Bf16, &[count], &[1]);
    let to = kernels::at_mut(y);
    let out = kernels::view(to, Code::Bf16, &[count], &[1]);
    for _ in 0..times {
        let done =
            Zips::<OP, { Width::Single }>::zip(out, a, Some(b), 0.0, 1.0);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// Writes `OP` of a row of `count` BF16 elements into a row of BF16 through
/// the map of the dense set `times` times, as the gate activation of a
/// decoder layer writes it, and answers the last element of the output.
fn mapped_brain<const OP: Unary>(
    [count]: [usize; 1],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || Elements {
        a: brain(count, GRID_LEFT, GRID_SCALE),
        b: Vec::new(),
        y: vec![0; count],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Elements { a, y, .. } = unsafe { &mut *row.state(build) };
    let x = kernels::view(kernels::at(a), Code::Bf16, &[count], &[1]);
    let to = kernels::at_mut(y);
    let out = kernels::view(to, Code::Bf16, &[count], &[1]);
    for _ in 0..times {
        let done = Maps::<OP, { Width::Single }>::map(out, x, 0.0, 0.0);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// The BF16 and binary32 rows of one conversion work.
struct Converted {
    brain: Vec<u16>,
    single: Vec<f32>,
}

/// Copies a row of `count` BF16 elements into a row of binary32 through the
/// copy of the dense set `times` times, as the RMS normalization of a decoder
/// layer widens its input, and answers the last element of the output.
fn widened([count]: [usize; 1], times: usize, row: &Row) -> Option<u64> {
    let build = || Converted {
        brain: brain(count, GRID_LEFT, GRID_SCALE),
        single: vec![0.0; count],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Converted { brain, single } = unsafe { &mut *row.state(build) };
    let x = kernels::view(kernels::at(brain), Code::Bf16, &[count], &[1]);
    let to = kernels::at_mut(single);
    let out = kernels::view(to, Code::F32, &[count], &[1]);
    for _ in 0..times {
        let done = Copies::<{ Rounding::Kept }>::copy(out, x);
        (done == Status::Done).then_some(())?;
    }
    single.last().map(|last| last.to_bits().into())
}

/// Copies a row of `count` binary32 elements into a row of BF16, each
/// narrowed to nearest, through the copy of the dense set `times` times, as
/// the RMS normalization of a decoder layer narrows its output, and answers
/// the last element of the output.
fn narrowed([count]: [usize; 1], times: usize, row: &Row) -> Option<u64> {
    let build = || Converted {
        brain: vec![0; count],
        single: levels(count, GRID_LEVELS, GRID_SCALE, 0.0)
            .view(0, count)
            .iter()
            .map(|&level| level / 3.0)
            .collect(),
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Converted { brain, single } = unsafe { &mut *row.state(build) };
    let x = kernels::view(kernels::at(single), Code::F32, &[count], &[1]);
    let to = kernels::at_mut(brain);
    let out = kernels::view(to, Code::Bf16, &[count], &[1]);
    for _ in 0..times {
        let done = Copies::<{ Rounding::Kept }>::copy(out, x);
        (done == Status::Done).then_some(())?;
    }
    brain.last().map(|&last| last.into())
}

/// Writes the RMS normalization of `tokens` rows of `width` BF16 elements
/// by a BF16 gain into BF16 rows through the layers of the dense set `times`
/// times, as `Qwen2RMSNorm` writes it, and answers the last element of the
/// output.
fn normalized(
    [tokens, width]: [usize; 2],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || Elements {
        a: brain(tokens * width, GRID_LEFT, GRID_SCALE),
        b: brain(width, GRID_RIGHT, GRID_SCALE),
        y: vec![0; tokens * width],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Elements { a, b, y } = unsafe { &mut *row.state(build) };
    let span = isize::try_from(width).ok()?;
    let rows = [tokens, width];
    let x = kernels::view(kernels::at(a), Code::Bf16, &rows, &[span, 1]);
    let weight = kernels::view(kernels::at(b), Code::Bf16, &[width], &[1]);
    let to = kernels::at_mut(y);
    let out = kernels::view(to, Code::Bf16, &rows, &[span, 1]);
    for _ in 0..times {
        let done = Layers::rms_norm(out, x, weight, RMS_EPSILON);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// Writes `silu(gate) * up` of `tokens` rows of `width` BF16 elements into
/// BF16 rows through the layers of the dense set `times` times, as the
/// `Qwen2MLP` activation writes it, and answers the last element of the
/// output.
fn gated([tokens, width]: [usize; 2], times: usize, row: &Row) -> Option<u64> {
    let build = || Elements {
        a: brain(tokens * width, GRID_LEFT, GRID_SCALE),
        b: brain(tokens * width, GRID_RIGHT, GRID_SCALE),
        y: vec![0; tokens * width],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Elements { a, b, y } = unsafe { &mut *row.state(build) };
    let span = isize::try_from(width).ok()?;
    let rows = [tokens, width];
    let gate = kernels::view(kernels::at(a), Code::Bf16, &rows, &[span, 1]);
    let up = kernels::view(kernels::at(b), Code::Bf16, &rows, &[span, 1]);
    let to = kernels::at_mut(y);
    let out = kernels::view(to, Code::Bf16, &rows, &[span, 1]);
    for _ in 0..times {
        let done = Layers::gated_silu(out, gate, up);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// The BF16 table, the `I64` ids and the BF16 rows of one embedding work.
struct Embedded {
    table: Vec<u16>,
    ids: Vec<i64>,
    y: Vec<u16>,
}

/// Writes the rows of a `vocabulary` by `width` BF16 table at `tokens` ids
/// spread over the table into BF16 rows through the layers of the dense set
/// `times` times, as `nn.Embedding` writes them, and answers the last
/// element of the output.
fn embedded(
    [tokens, vocabulary, width]: [usize; 3],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || Embedded {
        table: brain(vocabulary * width, GRID_LEFT, GRID_SCALE),
        ids: (0..tokens)
            .map(|index| {
                let id = index.wrapping_mul(EMBEDDING_STEP) % vocabulary;
                i64::try_from(id).unwrap_or_default()
            })
            .collect(),
        y: vec![0; tokens * width],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Embedded { table, ids, y } = unsafe { &mut *row.state(build) };
    let span = isize::try_from(width).ok()?;
    let at = kernels::at(table);
    let weight =
        kernels::view(at, Code::Bf16, &[vocabulary, width], &[span, 1]);
    let ids = kernels::view(kernels::at(ids), Code::I64, &[tokens], &[1]);
    let to = kernels::at_mut(y);
    let out = kernels::view(to, Code::Bf16, &[tokens, width], &[span, 1]);
    for _ in 0..times {
        let done = Layers::embedding(out, weight, ids);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// Writes the RMS normalization of `tokens` rows of `width` BF16 elements
/// with its gain in binary32 before the narrowing into BF16 rows through the
/// layers of the dense set `times` times, as `LlamaRMSNorm` writes it, and
/// answers the last element of the output.
fn normalized_wide(
    [tokens, width]: [usize; 2],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || Elements {
        a: brain(tokens * width, GRID_LEFT, GRID_SCALE),
        b: brain(width, GRID_RIGHT, GRID_SCALE),
        y: vec![0; tokens * width],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Elements { a, b, y } = unsafe { &mut *row.state(build) };
    let span = isize::try_from(width).ok()?;
    let rows = [tokens, width];
    let x = kernels::view(kernels::at(a), Code::Bf16, &rows, &[span, 1]);
    let weight = kernels::view(kernels::at(b), Code::Bf16, &[width], &[1]);
    let to = kernels::at_mut(y);
    let out = kernels::view(to, Code::Bf16, &rows, &[span, 1]);
    for _ in 0..times {
        let done = Layers::rms_norm_wide(out, x, weight, RMS_EPSILON);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// Writes the RMS normalization before its gain of `tokens` rows of `width`
/// BF16 elements into binary32 rows through the layers of the dense set
/// `times` times, and answers the last element of the output.
fn normalized_bare(
    [tokens, width]: [usize; 2],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || Converted {
        brain: brain(tokens * width, GRID_LEFT, GRID_SCALE),
        single: vec![0.0; tokens * width],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Converted { brain, single } = unsafe { &mut *row.state(build) };
    let span = isize::try_from(width).ok()?;
    let rows = [tokens, width];
    let x = kernels::view(kernels::at(brain), Code::Bf16, &rows, &[span, 1]);
    let to = kernels::at_mut(single);
    let out = kernels::view(to, Code::F32, &rows, &[span, 1]);
    for _ in 0..times {
        let done = Layers::rms_normalized(out, x, RMS_EPSILON);
        (done == Status::Done).then_some(())?;
    }
    single.last().map(|last| last.to_bits().into())
}

/// Writes `(up + 1) · gate · sigmoid(gate · α)` of the clamped `tokens`
/// rows of `width` BF16 elements into BF16 rows through the layers of the
/// dense set `times` times, as `GptOssExperts` writes it, and answers the
/// last element of the output.
fn clamped(
    [tokens, width]: [usize; 2],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || Elements {
        a: brain(tokens * width, GRID_LEFT, GRID_SCALE),
        b: brain(tokens * width, GRID_RIGHT, GRID_SCALE),
        y: vec![0; tokens * width],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Elements { a, b, y } = unsafe { &mut *row.state(build) };
    let span = isize::try_from(width).ok()?;
    let rows = [tokens, width];
    let gate = kernels::view(kernels::at(a), Code::Bf16, &rows, &[span, 1]);
    let up = kernels::view(kernels::at(b), Code::Bf16, &rows, &[span, 1]);
    let to = kernels::at_mut(y);
    let out = kernels::view(to, Code::Bf16, &rows, &[span, 1]);
    for _ in 0..times {
        let done = Layers::gated_clamped(out, gate, up, GATE_ALPHA, GATE_LIMIT);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// The BF16 query, key and rotary matrices, the `I64` positions and the
/// BF16 turned query and key of one rotary work.
struct Turned {
    query: Vec<u16>,
    key: Vec<u16>,
    table: Vec<u16>,
    positions: Vec<i64>,
    query_y: Vec<u16>,
    key_y: Vec<u16>,
}

/// Writes the rotary embedding of `tokens` rows of `heads` query heads and
/// `groups` key heads of `size` BF16 channels, at the positions `0` to
/// `tokens - 1` of a table of `places` positions, into BF16 rows through the
/// layers of the dense set `times` times, as `RotaryEmbeddingLayer` turns
/// the channel pairs `PAIRING` names (Qwen2.5-0.5B the halves of each head),
/// and answers the last element of the turned key.
fn turned<const PAIRING: Pairing>(
    [tokens, heads, groups, size, places]: [usize; 5],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let pairs = size / 2;
    let build = || Turned {
        query: brain(tokens * heads * size, GRID_LEFT, GRID_SCALE),
        key: brain(tokens * groups * size, GRID_RIGHT, GRID_SCALE),
        table: brain(places * pairs * 4, GRID_LEFT, GRID_SCALE),
        positions: (0..tokens)
            .map(|index| i64::try_from(index).unwrap_or_default())
            .collect(),
        query_y: vec![0; tokens * heads * size],
        key_y: vec![0; tokens * groups * size],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Turned {
        query,
        key,
        table,
        positions,
        query_y,
        key_y,
    } = unsafe { &mut *row.state(build) };
    let wide = isize::try_from(heads * size).ok()?;
    let narrow = isize::try_from(groups * size).ok()?;
    let at = kernels::at(table);
    let shape = [places, pairs, 2, 2];
    let strides = [isize::try_from(pairs * 4).ok()?, 4, 2, 1];
    let table = kernels::view(at, Code::Bf16, &shape, &strides);
    let count = isize::try_from(tokens).ok()?;
    let at = kernels::at(positions);
    let positions = kernels::view(at, Code::I64, &[1, tokens], &[count, 1]);
    let queries = [1, tokens, heads * size];
    let keys = [1, tokens, groups * size];
    let (wides, narrows) =
        ([wide * count, wide, 1], [narrow * count, narrow, 1]);
    let query = kernels::view(kernels::at(query), Code::Bf16, &queries, &wides);
    let key = kernels::view(kernels::at(key), Code::Bf16, &keys, &narrows);
    let to = kernels::at_mut(query_y);
    let query_out = kernels::view(to, Code::Bf16, &queries, &wides);
    let to = kernels::at_mut(key_y);
    let key_out = kernels::view(to, Code::Bf16, &keys, &narrows);
    for _ in 0..times {
        let done = Layers::rotary_embedding::<PAIRING>(
            query_out, key_out, positions, query, key, table, size, size,
        );
        (done == Status::Done).then_some(())?;
    }
    key_y.last().map(|&last| last.into())
}

/// The BF16 query, key and value cache, mask and attended rows of one
/// attention work.
struct Attended {
    query: Vec<u16>,
    keys: Vec<u16>,
    values: Vec<u16>,
    mask: Vec<u16>,
    y: Vec<u16>,
}

/// Writes the scaled dot-product attention of `queries` positions of
/// `groups` key heads of `per` query heads each, of `width` BF16 channels,
/// over the first `keys` positions of a key and value cache of `capacity`
/// positions with a visible mask, into the BF16 rows `[1, queries, heads,
/// width]` through the layers of the dense set `times` times, as
/// `Qwen2Attention` attends with its grouped heads, and answers the last
/// element of the output.
fn attended(
    [queries, keys, groups, per, width, capacity]: [usize; 6],
    times: usize,
    row: &Row,
    attend: fn(Operand, Operand, Operand, Operand, Operand, f64) -> Status,
) -> Option<u64> {
    let heads = groups * per;
    let build = || Attended {
        query: brain(queries * heads * width, GRID_LEFT, GRID_SCALE),
        keys: brain(groups * capacity * width, GRID_RIGHT, GRID_SCALE),
        values: brain(groups * capacity * width, GRID_LEFT, GRID_SCALE),
        mask: vec![0; queries * keys],
        y: vec![0; queries * heads * width],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Attended {
        query,
        keys: cached,
        values,
        mask,
        y,
    } = unsafe { &mut *row.state(build) };
    let [q, k, g, p, w, c] = [queries, keys, groups, per, width, capacity]
        .map(|extent| isize::try_from(extent).unwrap_or_default());
    let at = kernels::at(query);
    let grouped = [1, groups, per, queries, width];
    let strides = [q * g * p * w, p * w, w, g * p * w, 1];
    let query = kernels::view(at, Code::Bf16, &grouped, &strides);
    let cache = [1, groups, 1, keys, width];
    let strides = [g * c * w, c * w, k * w, w, 1];
    let key = kernels::view(kernels::at(cached), Code::Bf16, &cache, &strides);
    let value =
        kernels::view(kernels::at(values), Code::Bf16, &cache, &strides);
    let at = kernels::at(mask);
    let bias = [1, 1, 1, queries, keys];
    let mask =
        kernels::view(at, Code::Bf16, &bias, &[q * k, q * k, q * k, k, 1]);
    let to = kernels::at_mut(y);
    let rows = [1, queries, heads, width];
    let strides = [q * g * p * w, g * p * w, w, 1];
    let out = kernels::view(to, Code::Bf16, &rows, &strides);
    for _ in 0..times {
        let done = attend(out, query, key, value, mask, ATTENTION_SCALE);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// The BF16 query, key cache, mask and scores of one score work.
struct Scored {
    query: Vec<u16>,
    keys: Vec<u16>,
    mask: Vec<u16>,
    scores: Vec<u16>,
}

/// Writes the masked scores `query @ key.T * scale + mask` of `queries`
/// positions of `groups` key heads of `per` query heads of `width` BF16
/// channels over the first `keys` positions of a key cache of `capacity`
/// places into BF16 `[1, heads, queries, keys]` through the layers of the
/// dense set `times` times, and answers the last score.
fn scored(
    [queries, keys, groups, per, width, capacity]: [usize; 6],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let heads = groups * per;
    let build = || Scored {
        query: brain(queries * heads * width, GRID_LEFT, GRID_SCALE),
        keys: brain(groups * capacity * width, GRID_RIGHT, GRID_SCALE),
        mask: vec![0; queries * keys],
        scores: vec![0; heads * queries * keys],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Scored {
        query,
        keys: cached,
        mask,
        scores,
    } = unsafe { &mut *row.state(build) };
    let [q, k, g, p, w, c] = [queries, keys, groups, per, width, capacity]
        .map(|extent| isize::try_from(extent).unwrap_or_default());
    let grouped = [1, groups, per, queries, width];
    let strides = [q * g * p * w, p * w, w, g * p * w, 1];
    let query =
        kernels::view(kernels::at(query), Code::Bf16, &grouped, &strides);
    let cache = [1, groups, 1, keys, width];
    let strides = [g * c * w, c * w, k * w, w, 1];
    let key = kernels::view(kernels::at(cached), Code::Bf16, &cache, &strides);
    let bias = [1, 1, 1, queries, keys];
    let strides = [q * k, q * k, q * k, k, 1];
    let mask = kernels::view(kernels::at(mask), Code::Bf16, &bias, &strides);
    let to = kernels::at_mut(scores);
    let shape = [1, heads, queries, keys];
    let strides = [g * p * q * k, q * k, k, 1];
    let out = kernels::view(to, Code::Bf16, &shape, &strides);
    for _ in 0..times {
        let done =
            Layers::attention_scores(out, query, key, mask, ATTENTION_SCALE);
        (done == Status::Done).then_some(())?;
    }
    scores.last().map(|&last| last.into())
}

/// The BF16 weights, value cache and attended rows of one value work.
struct Weighed {
    weights: Vec<u16>,
    values: Vec<u16>,
    y: Vec<u16>,
}

/// Writes the product of the BF16 attention weights of `queries` positions
/// of `groups` key heads of `per` query heads over `keys` keys with the
/// first `keys` positions of a value cache of `capacity` places of `width`
/// BF16 channels into the BF16 rows `[1, queries, heads, width]` through the
/// layers of the dense set `times` times, and answers the last element.
fn weighed(
    [queries, keys, groups, per, width, capacity]: [usize; 6],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let heads = groups * per;
    let build = || Weighed {
        weights: brain(heads * queries * keys, GRID_LEFT, GRID_SCALE),
        values: brain(groups * capacity * width, GRID_RIGHT, GRID_SCALE),
        y: vec![0; queries * heads * width],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Weighed { weights, values, y } = unsafe { &mut *row.state(build) };
    let [q, k, g, p, w, c] = [queries, keys, groups, per, width, capacity]
        .map(|extent| isize::try_from(extent).unwrap_or_default());
    let product = [1, groups, per, queries, keys];
    let strides = [g * p * q * k, p * q * k, q * k, k, 1];
    let at = kernels::at(weights);
    let weights = kernels::view(at, Code::Bf16, &product, &strides);
    let cache = [1, groups, 1, keys, width];
    let strides = [g * c * w, c * w, k * w, w, 1];
    let value =
        kernels::view(kernels::at(values), Code::Bf16, &cache, &strides);
    let to = kernels::at_mut(y);
    let rows = [1, queries, heads, width];
    let strides = [q * g * p * w, g * p * w, w, 1];
    let out = kernels::view(to, Code::Bf16, &rows, &strides);
    for _ in 0..times {
        let done = Layers::attend_values(out, weights, value);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// The BF16 heads, rotary matrices and turned heads of one turn work.
struct Rotated {
    x: Vec<u16>,
    matrices: Vec<u16>,
    y: Vec<u16>,
}

/// The rotary state of `tokens` rows of `heads` heads of `size` BF16
/// channels: the heads, the 2×2 matrices of their channel pairs and the
/// turned heads.
fn rotary_state([tokens, heads, size]: [usize; 3]) -> Rotated {
    Rotated {
        x: brain(tokens * heads * size, GRID_LEFT, GRID_SCALE),
        matrices: brain(tokens * size / 2 * 4, GRID_RIGHT, GRID_SCALE),
        y: vec![0; tokens * heads * size],
    }
}

/// Writes the channel pairs `PAIRING` names of `tokens` rows of `heads`
/// heads of `size` BF16 channels `[1, tokens, heads, size]` turned by their
/// 2×2 matrices into BF16 heads through the turn of the dense set `times`
/// times, and answers the last element.
fn rotated<const PAIRING: Pairing>(
    [tokens, heads, size]: [usize; 3],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let extent = [tokens, heads, size];
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Rotated { x, matrices, y } =
        unsafe { &mut *row.state(|| rotary_state(extent)) };
    let pairs = size / 2;
    let [t, h, s, p] = [tokens, heads, size, pairs]
        .map(|extent| isize::try_from(extent).unwrap_or_default());
    let shape = [1, tokens, pairs, 2, 2];
    let at = kernels::at(matrices);
    let matrices =
        kernels::view(at, Code::Bf16, &shape, &[t * p * 4, p * 4, 4, 2, 1]);
    let rows = [1, tokens, heads, size];
    let strides = [t * h * s, h * s, s, 1];
    let x = kernels::view(kernels::at(x), Code::Bf16, &rows, &strides);
    let out = kernels::view(kernels::at_mut(y), Code::Bf16, &rows, &strides);
    for _ in 0..times {
        let done = Layers::rotary::<PAIRING>(out, x, matrices);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// Writes the hidden rows `[1, tokens, heads · size]` of `tokens` positions,
/// each head of `size` BF16 channels its channel pairs `PAIRING` names
/// turned by their 2×2 matrices, into BF16 rows through the turn of the
/// heads of the dense set `times` times, and answers the last element.
fn rotated_heads<const PAIRING: Pairing>(
    [tokens, heads, size]: [usize; 3],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let extent = [tokens, heads, size];
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Rotated { x, matrices, y } =
        unsafe { &mut *row.state(|| rotary_state(extent)) };
    let pairs = size / 2;
    let [t, h, s, p] = [tokens, heads, size, pairs]
        .map(|extent| isize::try_from(extent).unwrap_or_default());
    let shape = [1, tokens, pairs, 2, 2];
    let at = kernels::at(matrices);
    let matrices =
        kernels::view(at, Code::Bf16, &shape, &[t * p * 4, p * 4, 4, 2, 1]);
    let rows = [1, tokens, heads * size];
    let strides = [t * h * s, h * s, 1];
    let x = kernels::view(kernels::at(x), Code::Bf16, &rows, &strides);
    let out = kernels::view(kernels::at_mut(y), Code::Bf16, &rows, &strides);
    for _ in 0..times {
        let done =
            Layers::rotary_heads::<PAIRING>(out, x, matrices, size, size);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// The BF16 heads, `cos` and `sin` tables and turned heads of one
/// `apply_rotary_pos_emb` work.
struct Waved {
    x: Vec<u16>,
    cos: Vec<u16>,
    sin: Vec<u16>,
    y: Vec<u16>,
}

/// Writes `x · cos + rotate_half(x) · sin` of `heads` heads of `tokens`
/// positions of `size` BF16 channels into BF16 heads through the layers of
/// the dense set `times` times, as `apply_rotary_pos_emb` of the
/// `transformers` decoders writes it, and answers the last element.
fn waved(
    [tokens, heads, size]: [usize; 3],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let pairs = size / 2;
    let build = || Waved {
        x: brain(heads * tokens * size, GRID_LEFT, GRID_SCALE),
        cos: brain(tokens * pairs, GRID_RIGHT, GRID_SCALE),
        sin: brain(tokens * pairs, GRID_LEFT, GRID_SCALE),
        y: vec![0; heads * tokens * size],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Waved { x, cos, sin, y } = unsafe { &mut *row.state(build) };
    let [t, h, s, p] = [tokens, heads, size, pairs]
        .map(|extent| isize::try_from(extent).unwrap_or_default());
    let rows = [1, heads, tokens, size];
    let strides = [h * t * s, t * s, s, 1];
    let x = kernels::view(kernels::at(x), Code::Bf16, &rows, &strides);
    let out = kernels::view(kernels::at_mut(y), Code::Bf16, &rows, &strides);
    let table = [1, tokens, pairs];
    let steps = [t * p, p, 1];
    let cos = kernels::view(kernels::at(cos), Code::Bf16, &table, &steps);
    let sin = kernels::view(kernels::at(sin), Code::Bf16, &table, &steps);
    for _ in 0..times {
        let done = Layers::rotary_cos_sin(out, x, cos, sin);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// The `I64` positions, binary32 inverse frequencies and BF16 tables of one
/// table work.
struct Tabled {
    positions: Vec<i64>,
    inverse: Vec<f32>,
    cos: Vec<u16>,
    sin: Vec<u16>,
}

/// Writes the BF16 `cos` and `sin` tables of `tokens` positions over
/// `pairs` inverse frequencies through the layers of the dense set `times`
/// times, as the rotary embedding of the `transformers` decoders writes
/// them, and answers the last element of the `sin` table.
fn tabled([tokens, pairs]: [usize; 2], times: usize, row: &Row) -> Option<u64> {
    let build = || Tabled {
        positions: (0..tokens)
            .map(|place| i64::try_from(place).unwrap_or_default())
            .collect(),
        inverse: levels(pairs, GRID_LEVELS, GRID_SCALE, 0.0)
            .view(0, pairs)
            .to_vec(),
        cos: vec![0; tokens * pairs],
        sin: vec![0; tokens * pairs],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Tabled {
        positions,
        inverse,
        cos,
        sin,
    } = unsafe { &mut *row.state(build) };
    let [t, p] = [tokens, pairs]
        .map(|extent| isize::try_from(extent).unwrap_or_default());
    let at = kernels::at(positions);
    let positions = kernels::view(at, Code::I64, &[1, tokens], &[t, 1]);
    let inverse =
        kernels::view(kernels::at(inverse), Code::F32, &[pairs], &[1]);
    let table = [1, tokens, pairs];
    let steps = [t * p, p, 1];
    let cos_y = kernels::view(kernels::at_mut(cos), Code::Bf16, &table, &steps);
    let sin_y = kernels::view(kernels::at_mut(sin), Code::Bf16, &table, &steps);
    for _ in 0..times {
        let done = Layers::rotary_tables(cos_y, sin_y, positions, inverse, 1.0);
        (done == Status::Done).then_some(())?;
    }
    sin.last().map(|&last| last.into())
}

/// Writes the `dim / 2` binary32 values of the rotary initialization
/// `initial` of the dense set (the powers or the default inverse
/// frequencies over [`ROTARY_BASE`]) `times` times, as the rotary embedding
/// of the `transformers` decoders writes them at load, and answers the bits
/// of the last value.
fn initialized(
    dim: usize,
    times: usize,
    row: &Row,
    initial: fn(Operand, usize, f64) -> Status,
) -> Option<u64> {
    let pairs = dim / 2;
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let values = unsafe { &mut *row.state(|| vec![F32_ZERO; pairs]) };
    let y = kernels::view(kernels::at_mut(values), Code::F32, &[pairs], &[1]);
    for _ in 0..times {
        let done = initial(y, dim, ROTARY_BASE);
        (done == Status::Done).then_some(())?;
    }
    values.last().map(|last| last.to_bits().into())
}

/// Writes the 64 binary32 inverse frequencies of the Llama 3 rotary scaling
/// of Llama-3.1-8B through the layers of the dense set `times` times and
/// answers the bits of the last frequency.
fn scaled_llama3(times: usize, row: &Row) -> Option<u64> {
    let dim = arrive(LLAMA3_DIM);
    let pairs = dim / 2;
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let values = unsafe { &mut *row.state(|| vec![F32_ZERO; pairs]) };
    let y = kernels::view(kernels::at_mut(values), Code::F32, &[pairs], &[1]);
    for _ in 0..times {
        let done = Layers::rotary_frequencies_llama3(
            y,
            dim,
            LLAMA3_BASE,
            LLAMA3_FACTOR,
            LLAMA3_LOW,
            LLAMA3_HIGH,
            LLAMA3_ORIGINAL,
        );
        (done == Status::Done).then_some(())?;
    }
    values.last().map(|last| last.to_bits().into())
}

/// Writes the 32 binary32 inverse frequencies of the YaRN rotary scaling of
/// GPT-OSS-20B through the layers of the dense set `times` times and
/// answers the bits of the last frequency.
fn scaled_yarn(times: usize, row: &Row) -> Option<u64> {
    let dim = arrive(YARN_DIM);
    let pairs = dim / 2;
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let values = unsafe { &mut *row.state(|| vec![F32_ZERO; pairs]) };
    let y = kernels::view(kernels::at_mut(values), Code::F32, &[pairs], &[1]);
    for _ in 0..times {
        let done = Layers::rotary_frequencies_yarn(
            y,
            dim,
            YARN_BASE,
            YARN_FACTOR,
            YARN_LOW,
            YARN_HIGH,
        );
        (done == Status::Done).then_some(())?;
    }
    values.last().map(|last| last.to_bits().into())
}

/// The binary32 inverse frequencies and the BF16 rotation matrices of one
/// matrix work.
struct Matrixed {
    inverse: Vec<f32>,
    matrices: Vec<u16>,
}

/// Writes the BF16 rotation matrices `[positions, pairs, 2, 2]` of the
/// positions `0..positions` over `pairs` inverse frequencies through the
/// layers of the dense set `times` times, as the rotary embedding of the
/// official RNGD graph caches them at load, and answers the last element.
fn matrixed(
    [positions, pairs]: [usize; 2],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || Matrixed {
        inverse: levels(pairs, GRID_LEVELS, GRID_SCALE, 0.0)
            .view(0, pairs)
            .to_vec(),
        matrices: vec![0; positions * pairs * 4],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Matrixed { inverse, matrices } = unsafe { &mut *row.state(build) };
    let p = isize::try_from(pairs).unwrap_or_default();
    let inverse =
        kernels::view(kernels::at(inverse), Code::F32, &[pairs], &[1]);
    let cache = [positions, pairs, 2, 2];
    let steps = [p * 4, 4, 2, 1];
    let y =
        kernels::view(kernels::at_mut(matrices), Code::Bf16, &cache, &steps);
    for _ in 0..times {
        let done = Layers::rotary_matrices(y, inverse, 1.0);
        (done == Status::Done).then_some(())?;
    }
    matrices.last().map(|&last| last.into())
}

/// The BF16 router logits and routing weights and the `I32` expert indices
/// of one router work.
struct Routed {
    logits: Vec<u16>,
    weights: Vec<u16>,
    indices: Vec<i32>,
}

/// Writes the `top` largest of `experts` BF16 router logits of each of
/// `tokens` tokens, their places and their softmax into BF16 routing
/// weights through the layers of the dense set `times` times, as the router
/// of `GptOssMLP` writes them, and answers the last weight.
fn routed(
    [tokens, experts, top]: [usize; 3],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || Routed {
        logits: brain(tokens * experts, GRID_LEFT, GRID_SCALE),
        weights: vec![0; tokens * top],
        indices: vec![0; tokens * top],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Routed {
        logits,
        weights,
        indices,
    } = unsafe { &mut *row.state(build) };
    let [e, k] = [experts, top]
        .map(|extent| isize::try_from(extent).unwrap_or_default());
    let at = kernels::at(logits);
    let logits = kernels::view(at, Code::Bf16, &[tokens, experts], &[e, 1]);
    let to = kernels::at_mut(weights);
    let out = kernels::view(to, Code::Bf16, &[tokens, top], &[k, 1]);
    let to = kernels::at_mut(indices);
    let places = kernels::view(to, Code::I32, &[tokens, top], &[k, 1]);
    for _ in 0..times {
        let done = Layers::route_experts(out, places, logits);
        (done == Status::Done).then_some(())?;
    }
    weights.last().map(|&last| last.into())
}

/// The BF16 query, repeated key and value heads, mask, sinks and attended
/// rows of one attention work with sinks.
struct Sunk {
    query: Vec<u16>,
    keys: Vec<u16>,
    values: Vec<u16>,
    mask: Vec<u16>,
    sinks: Vec<u16>,
    y: Vec<u16>,
}

/// Writes the GPT-OSS attention of `queries` positions of `heads` heads of
/// `width` BF16 channels over `keys` keys of the repeated key and value
/// heads, each head's sink logit joined to its scores, into the BF16 rows
/// `[1, queries, heads, width]` through the layers of the dense set `times`
/// times, and answers the last element.
fn sunk(
    [queries, keys, heads, width]: [usize; 4],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || Sunk {
        query: brain(heads * queries * width, GRID_LEFT, GRID_SCALE),
        keys: brain(heads * keys * width, GRID_RIGHT, GRID_SCALE),
        values: brain(heads * keys * width, GRID_LEFT, GRID_SCALE),
        mask: vec![0; queries * keys],
        sinks: brain(heads, GRID_RIGHT, GRID_SCALE),
        y: vec![0; queries * heads * width],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Sunk {
        query,
        keys: cached,
        values,
        mask,
        sinks,
        y,
    } = unsafe { &mut *row.state(build) };
    let [q, k, h, w] = [queries, keys, heads, width]
        .map(|extent| isize::try_from(extent).unwrap_or_default());
    let shape = [1, heads, queries, width];
    let strides = [h * q * w, q * w, w, 1];
    let query = kernels::view(kernels::at(query), Code::Bf16, &shape, &strides);
    let cache = [1, heads, keys, width];
    let strides = [h * k * w, k * w, w, 1];
    let key = kernels::view(kernels::at(cached), Code::Bf16, &cache, &strides);
    let value =
        kernels::view(kernels::at(values), Code::Bf16, &cache, &strides);
    let bias = [1, 1, queries, keys];
    let strides = [q * k, q * k, k, 1];
    let mask = kernels::view(kernels::at(mask), Code::Bf16, &bias, &strides);
    let sinks = kernels::view(kernels::at(sinks), Code::Bf16, &[heads], &[1]);
    let to = kernels::at_mut(y);
    let rows = [1, queries, heads, width];
    let strides = [q * h * w, h * w, w, 1];
    let out = kernels::view(to, Code::Bf16, &rows, &strides);
    for _ in 0..times {
        let done = Layers::attention_sinks(
            out,
            query,
            key,
            value,
            mask,
            ATTENTION_SCALE,
            sinks,
        );
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// The BF16 input, FP8 E4M3 weight, binary32 block scales and BF16 output
/// of one FP8 linear work.
struct Quantized {
    input: Vec<u16>,
    weight: Vec<u8>,
    scale: Vec<f32>,
    y: Vec<u16>,
}

/// Writes the dynamic FP8 linear layer of `tokens` BF16 rows of `depth`
/// channels by an E4M3 weight `[width, depth]` with one binary32 scale a
/// block of `block` by `block` into BF16 rows through the layers of the
/// dense set `times` times, as the FP8 Llama-3.1-8B projects them, and
/// answers the last element.
fn quantized(
    [tokens, depth, width, block]: [usize; 4],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let (rows, columns) = (width / block, depth / block);
    let build = || Quantized {
        input: brain(tokens * depth, GRID_LEFT, GRID_SCALE),
        weight: (0..width * depth)
            .map(|index| periodic(index, GRID_RIGHT))
            .collect(),
        scale: levels(rows * columns, GRID_LEVELS, GRID_SCALE, 1.0)
            .view(0, rows * columns)
            .to_vec(),
        y: vec![0; tokens * width],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Quantized {
        input,
        weight,
        scale,
        y,
    } = unsafe { &mut *row.state(build) };
    let [d, w, c] = [depth, width, columns]
        .map(|extent| isize::try_from(extent).unwrap_or_default());
    let at = kernels::at(input);
    let input = kernels::view(at, Code::Bf16, &[tokens, depth], &[d, 1]);
    let at = kernels::at(weight);
    let weight = kernels::view(at, Code::F8e4m3, &[width, depth], &[d, 1]);
    let at = kernels::at(scale);
    let scale = kernels::view(at, Code::F32, &[rows, columns], &[c, 1]);
    let to = kernels::at_mut(y);
    let out = kernels::view(to, Code::Bf16, &[tokens, width], &[w, 1]);
    for _ in 0..times {
        let done = Layers::linear_fp8(out, input, weight, scale);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// The MXFP4 codes, E8M0 exponents and BF16 biases of the gate-up and down
/// projections of `experts` experts of GPT-OSS, the BF16 tokens, the `I32`
/// routed experts and the BF16 answers of one expert work.
struct Packed {
    gate_up_blocks: Vec<u8>,
    gate_up_scales: Vec<u8>,
    gate_up_bias: Vec<u16>,
    down_blocks: Vec<u8>,
    down_scales: Vec<u8>,
    down_bias: Vec<u16>,
    x: Vec<u16>,
    indices: Vec<i32>,
    y: Vec<u16>,
}

/// The weights of `experts` experts of `hidden` channels, `tokens` tokens
/// routed each to `top` experts in turn and their answers of `answers`
/// elements: every code a level of the grid, every exponent one.
fn packed(
    [tokens, experts, top, hidden]: [usize; 4],
    answers: usize,
) -> Packed {
    let codes = |count: usize| -> Vec<u8> {
        (0..count)
            .map(|index| periodic(index, GRID_RIGHT))
            .collect()
    };
    let wide = 2 * hidden;
    Packed {
        gate_up_blocks: codes(experts * wide * hidden / 2),
        gate_up_scales: vec![E8M0_ONE; experts * wide * hidden / MXFP4_BLOCK],
        gate_up_bias: brain(experts * wide, GRID_LEFT, GRID_SCALE),
        down_blocks: codes(experts * hidden * hidden / 2),
        down_scales: vec![E8M0_ONE; experts * hidden * hidden / MXFP4_BLOCK],
        down_bias: brain(experts * hidden, GRID_RIGHT, GRID_SCALE),
        x: brain(tokens * hidden, GRID_LEFT, GRID_SCALE),
        indices: (0..tokens * top)
            .map(|place| i32::try_from(place % experts).unwrap_or_default())
            .collect(),
        y: vec![0; answers],
    }
}

/// The views `[blocks, scales, bias]` of the projection of `out` by `in`
/// channels of every one of `experts` experts, stored `[expert, out, in]`
/// as GPT-OSS packs them.
fn projection(
    [blocks, scales, bias]: [u64; 3],
    [experts, out, depth]: [usize; 3],
) -> [Operand; 3] {
    let [o, d] =
        [out, depth].map(|extent| isize::try_from(extent).unwrap_or_default());
    let b = d / isize::try_from(MXFP4_BLOCK).unwrap_or_default();
    [
        kernels::view(
            blocks,
            Code::E2m1,
            &[experts, out, depth],
            &[o * d, d, 1],
        ),
        kernels::view(
            scales,
            Code::E8m0,
            &[experts, out, depth / MXFP4_BLOCK],
            &[o * b, b, 1],
        ),
        kernels::view(bias, Code::Bf16, &[experts, out], &[o, 1]),
    ]
}

/// The views `[blocks, scales, bias]` of expert zero of a projection, its
/// blocks and scales turned to `[in, out]` as the experts take them.
fn first_expert([blocks, scales, bias]: [Operand; 3]) -> [Operand; 3] {
    [
        blocks.select(0, 0).transpose(0, 1),
        scales.select(0, 0).transpose(0, 1),
        bias.select(0, 0),
    ]
}

/// Writes the gate and up projection `x @ W + b` of `tokens` BF16 tokens of
/// `hidden` channels by the MXFP4 weights of one GPT-OSS expert into BF16
/// rows of `2 · hidden` through the layers of the dense set `times` times,
/// and answers the last element.
fn expert_projected(
    [tokens, hidden]: [usize; 2],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let wide = 2 * hidden;
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let state = unsafe {
        &mut *row.state(|| packed([tokens, 1, 1, hidden], tokens * wide))
    };
    let parts = [
        kernels::at(&state.gate_up_blocks),
        kernels::at(&state.gate_up_scales),
        kernels::at(&state.gate_up_bias),
    ];
    let [blocks, scales, bias] =
        first_expert(projection(parts, [1, wide, hidden]));
    let h = isize::try_from(hidden).ok()?;
    let at = kernels::at(&state.x);
    let x = kernels::view(at, Code::Bf16, &[tokens, hidden], &[h, 1]);
    let to = kernels::at_mut(&mut state.y);
    let out = kernels::view(to, Code::Bf16, &[tokens, wide], &[2 * h, 1]);
    for _ in 0..times {
        let done = Layers::expert_linear(out, x, blocks, scales, bias);
        (done == Status::Done).then_some(())?;
    }
    state.y.last().map(|&last| last.into())
}

/// Writes one GPT-OSS expert of `tokens` BF16 tokens of `hidden` channels
/// (the gate and up projection, the clamped gate, the down projection) into
/// BF16 rows through the layers of the dense set `times` times, and answers
/// the last element.
fn expert_whole(
    [tokens, hidden]: [usize; 2],
    times: usize,
    row: &Row,
) -> Option<u64> {
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let state = unsafe {
        &mut *row.state(|| packed([tokens, 1, 1, hidden], tokens * hidden))
    };
    let [gate_up_blocks, gate_up_scales, gate_up_bias] =
        first_expert(projection(
            [
                kernels::at(&state.gate_up_blocks),
                kernels::at(&state.gate_up_scales),
                kernels::at(&state.gate_up_bias),
            ],
            [1, 2 * hidden, hidden],
        ));
    let [down_blocks, down_scales, down_bias] = first_expert(projection(
        [
            kernels::at(&state.down_blocks),
            kernels::at(&state.down_scales),
            kernels::at(&state.down_bias),
        ],
        [1, hidden, hidden],
    ));
    let h = isize::try_from(hidden).ok()?;
    let at = kernels::at(&state.x);
    let x = kernels::view(at, Code::Bf16, &[tokens, hidden], &[h, 1]);
    let to = kernels::at_mut(&mut state.y);
    let out = kernels::view(to, Code::Bf16, &[tokens, hidden], &[h, 1]);
    for _ in 0..times {
        let done = Layers::expert(
            out,
            x,
            gate_up_blocks,
            gate_up_scales,
            gate_up_bias,
            down_blocks,
            down_scales,
            down_bias,
            GATE_ALPHA,
            GATE_LIMIT,
        );
        (done == Status::Done).then_some(())?;
    }
    state.y.last().map(|&last| last.into())
}

/// Writes the experts of GPT-OSS, `experts` experts of `hidden` channels,
/// for `tokens` BF16 tokens each routed to `top` experts into the BF16
/// answers `[tokens, top, hidden]` through the loop `route` of the layers
/// of the dense set (the weight-stationary or the activation-stationary
/// one) `times` times, and answers the last element.
fn experts_routed(
    [tokens, experts, top, hidden]: [usize; 4],
    times: usize,
    row: &Row,
    route: Route,
) -> Option<u64> {
    let extent = [tokens, experts, top, hidden];
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let state =
        unsafe { &mut *row.state(|| packed(extent, tokens * top * hidden)) };
    let [gate_up_blocks, gate_up_scales, gate_up_bias] = projection(
        [
            kernels::at(&state.gate_up_blocks),
            kernels::at(&state.gate_up_scales),
            kernels::at(&state.gate_up_bias),
        ],
        [experts, 2 * hidden, hidden],
    );
    let [down_blocks, down_scales, down_bias] = projection(
        [
            kernels::at(&state.down_blocks),
            kernels::at(&state.down_scales),
            kernels::at(&state.down_bias),
        ],
        [experts, hidden, hidden],
    );
    let [h, k] =
        [hidden, top].map(|extent| isize::try_from(extent).unwrap_or_default());
    let at = kernels::at(&state.x);
    let x = kernels::view(at, Code::Bf16, &[tokens, hidden], &[h, 1]);
    let at = kernels::at(&state.indices);
    let indices = kernels::view(at, Code::I32, &[tokens, top], &[k, 1]);
    let to = kernels::at_mut(&mut state.y);
    let out =
        kernels::view(to, Code::Bf16, &[tokens, top, hidden], &[k * h, h, 1]);
    for _ in 0..times {
        let done = route(
            out,
            x,
            indices,
            gate_up_blocks,
            gate_up_scales,
            gate_up_bias,
            down_blocks,
            down_scales,
            down_bias,
            GATE_ALPHA,
            GATE_LIMIT,
        );
        (done == Status::Done).then_some(())?;
    }
    state.y.last().map(|&last| last.into())
}

/// One routed loop of the experts of the dense set, as its trait names it.
type Route = fn(
    Operand,
    Operand,
    Operand,
    Operand,
    Operand,
    Operand,
    Operand,
    Operand,
    Operand,
    f64,
    f64,
) -> Status;

/// The BF16 halves and joined rows of one join work.
struct Joined {
    first: Vec<u16>,
    second: Vec<u16>,
    y: Vec<u16>,
}

/// Writes the two halves of `tokens` rows of `heads` heads of `half` BF16
/// channels each into the rows of `2 · half` channels of every head through
/// the join of the dense set `times` times, as the rotary heads join their
/// turned and passed channels, and answers the last element.
fn joined(
    [tokens, heads, half]: [usize; 3],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let count = tokens * heads * half;
    let build = || Joined {
        first: brain(count, GRID_LEFT, GRID_SCALE),
        second: brain(count, GRID_RIGHT, GRID_SCALE),
        y: vec![0; 2 * count],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Joined { first, second, y } = unsafe { &mut *row.state(build) };
    let [t, h, w] = [tokens, heads, half]
        .map(|extent| isize::try_from(extent).unwrap_or_default());
    let shape = [1, tokens, heads, half];
    let strides = [t * h * w, h * w, w, 1];
    let first = kernels::view(kernels::at(first), Code::Bf16, &shape, &strides);
    let second =
        kernels::view(kernels::at(second), Code::Bf16, &shape, &strides);
    let to = kernels::at_mut(y);
    let rows = [1, tokens, heads, 2 * half];
    let strides = [2 * t * h * w, 2 * h * w, 2 * w, 1];
    let out = kernels::view(to, Code::Bf16, &rows, &strides);
    for _ in 0..times {
        let done = Cats::cat(out, &[first, second], 3);
        (done == Status::Done).then_some(())?;
    }
    y.last().map(|&last| last.into())
}

/// The BF16 key and value cache, the `I64` positions and the BF16 step
/// keys and values of one cache work.
struct Cached {
    keys: Vec<u16>,
    values: Vec<u16>,
    positions: Vec<i64>,
    key: Vec<u16>,
    value: Vec<u16>,
}

/// Writes the keys and values of `tokens` positions of `groups` heads of
/// `width` BF16 channels, stored `[1, tokens, groups, width]`, at the last
/// `tokens` places of a cache `[1, groups, capacity, width]` through the
/// layers of the dense set `times` times, as the static cache of a decoder
/// layer writes them, and answers the last element of the value cache.
fn cached(
    [tokens, groups, width, capacity]: [usize; 4],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || Cached {
        keys: vec![0; groups * capacity * width],
        values: vec![0; groups * capacity * width],
        positions: (capacity - tokens..capacity)
            .map(|place| i64::try_from(place).unwrap_or_default())
            .collect(),
        key: brain(tokens * groups * width, GRID_LEFT, GRID_SCALE),
        value: brain(tokens * groups * width, GRID_RIGHT, GRID_SCALE),
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Cached {
        keys,
        values,
        positions,
        key,
        value,
    } = unsafe { &mut *row.state(build) };
    let [t, g, w, c] = [tokens, groups, width, capacity]
        .map(|extent| isize::try_from(extent).unwrap_or_default());
    let cache = [1, groups, capacity, width];
    let strides = [g * c * w, c * w, w, 1];
    let keys_out =
        kernels::view(kernels::at_mut(keys), Code::Bf16, &cache, &strides);
    let to = kernels::at_mut(values);
    let values_out = kernels::view(to, Code::Bf16, &cache, &strides);
    let at = kernels::at(positions);
    let positions = kernels::view(at, Code::I64, &[tokens], &[1]);
    let steps = [1, groups, tokens, width];
    let strides = [t * g * w, w, g * w, 1];
    let key = kernels::view(kernels::at(key), Code::Bf16, &steps, &strides);
    let value = kernels::view(kernels::at(value), Code::Bf16, &steps, &strides);
    for _ in 0..times {
        let done = Layers::cache_update(
            keys_out, values_out, 2, positions, key, value,
        );
        (done == Status::Done).then_some(())?;
    }
    values.last().map(|&last| last.into())
}

/// The `I64` positions and the BF16 bias of one mask work.
struct Masked {
    positions: Vec<i64>,
    mask: Vec<u16>,
}

/// Writes the additive causal mask of `queries` positions, the last of
/// `keys`, over `keys` keys into BF16 `[1, 1, queries, keys]` through the
/// layers of the dense set `times` times, as `sdpa_mask` writes it, and
/// answers the last element of the mask.
fn masked([queries, keys]: [usize; 2], times: usize, row: &Row) -> Option<u64> {
    let build = || Masked {
        positions: (keys - queries..keys)
            .map(|place| i64::try_from(place).unwrap_or_default())
            .collect(),
        mask: vec![0; queries * keys],
    };
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let Masked { positions, mask } = unsafe { &mut *row.state(build) };
    let [q, k] = [queries, keys]
        .map(|extent| isize::try_from(extent).unwrap_or_default());
    let at = kernels::at(positions);
    let positions = kernels::view(at, Code::I64, &[queries], &[1]);
    let to = kernels::at_mut(mask);
    let bias = [1, 1, queries, keys];
    let out = kernels::view(to, Code::Bf16, &bias, &[q * k, q * k, k, 1]);
    for _ in 0..times {
        let done = Layers::attention_mask(out, positions, None);
        (done == Status::Done).then_some(())?;
    }
    mask.last().map(|&last| last.into())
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
    let output = c.view(skew, count);
    for _ in 0..times {
        kernels::fuse(a.view(skew, count), b.view(skew, count), output, scale);
    }
    Some(output.last().map_or(0, |&last| last.bits()))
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
    let left = &*a.view(skew, count);
    let mut sum = T::default();
    for _ in 0..times {
        sum = sum + kernels::dot(left, b.view(skew, count));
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
    let cube = &*a.view(skew, count);
    let mut sum = T::default();
    for _ in 0..times {
        sum = sum + kernels::sum(cube);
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
    let hypercube = &*a.view(skew, count);
    let mut sum = T::default();
    for _ in 0..times {
        sum = sum + kernels::reversed(hypercube, edge)?;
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
    kernels::matmul(
        [rows, depth, columns],
        input.view(0, rows * depth),
        weights.view(0, depth * columns),
        output.view(0, rows * columns),
    );
    Some(())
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
                *value = network::silu(g) * u;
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
            classes += logits
                .chunks(NN_CLASSES)
                .filter_map(network::argmax)
                .sum::<usize>();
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
    cache: Cache<ATTENTION_HEADS, WIDTH>,
    tokens: Vec<Token<ATTENTION_HEADS, WIDTH>>,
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
        let token = |index: usize| Token {
            key: array::from_fn(|head| {
                array::from_fn(|column| level(index + head + column))
            }),
            value: array::from_fn(|head| {
                array::from_fn(|column| level(index + 2 * head + column))
            }),
        };
        let tokens: Vec<Token<ATTENTION_HEADS, WIDTH>> =
            (0..tokens).map(token).collect();
        let query = array::from_fn(|head| {
            array::from_fn(|column| level(head + column + 1))
        });
        Attention {
            cache: Cache::new(tokens.len()),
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
    let mut output = [[0.0; WIDTH]; ATTENTION_QUERIES];
    for _ in 0..times {
        let kept = cache.len().min(if prefill { 0 } else { tokens - 1 });
        cache.truncate(kept)?;
        for (index, &token) in all.iter().enumerate().skip(kept) {
            cache.push(token)?;
            if prefill || index + 1 == tokens {
                cache.attend(query, NN_SCALE, &mut output)?;
                sum += <f32 as Sum<{ Tolerance::Exact }>>::sum(
                    output.as_flattened(),
                );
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
            "pow" mapped elementary::powers,
            "sin" transcend elementary::sin,
            "cos" transcend elementary::cos,
            "sqrt" mapped elementary::square_roots,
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
            let answer =
                linear::<{ Summation::Single }>(extent, arrive(1), &ROW);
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

/// Publishes the works of [`linears`] summed in BFloat16 pairs
/// ([`Summation::Paired`]) at the same row counts and projections.
macro_rules! paired {
    ($($size:literal $extent:expr),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat("linear_paired_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = $extent.map(arrive);
            let answer =
                linear::<{ Summation::Paired }>(extent, arrive(1), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }
    )+};
}

paired! {
    "1_896_896" [1, 896, 896], "1_896_4864" [1, 896, 4_864],
    "1_4864_896" [1, 4_864, 896], "512_896_896" [512, 896, 896],
    "512_896_4864" [512, 896, 4_864], "512_4864_896" [512, 4_864, 896],
    "1_896_151936" [1, 896, 151_936], "1_4096_14336" [1, 4_096, 14_336],
    "1_14336_4096" [1, 14_336, 4_096]
}

/// Publishes the element works of a decoder layer of Qwen2.5-0.5B over BF16
/// at the widths of one row (a decode step) and of 128 rows (a prefill): the
/// residual sum and the gated product ([`zipped`]), the SiLU of the gate
/// ([`mapped_brain`]) and the widening and the narrowing copy of the RMS
/// normalization ([`widened`], [`narrowed`]) over the hidden and the
/// intermediate width.
macro_rules! elements {
    ($($size:literal $extent:expr),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat("zip_add_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = $extent.map(arrive);
            let answer = zipped::<{ Binary::Add }>(extent, arrive(1), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("zip_mul_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = $extent.map(arrive);
            let answer = zipped::<{ Binary::Mul }>(extent, arrive(1), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("map_silu_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = $extent.map(arrive);
            let answer =
                mapped_brain::<{ Unary::Silu }>(extent, arrive(1), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("copy_widen_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = $extent.map(arrive);
            Ok(widened(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("copy_narrow_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = $extent.map(arrive);
            Ok(narrowed(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }
    )+};
}

elements! {
    "896" [896], "4864" [4_864], "114688" [114_688], "622592" [622_592]
}

/// The layer works of the decoders, each the basic scenario of one layer
/// function of the dense set over `tokens` rows at the widths of
/// Qwen2.5-0.5B: the RMS normalization of the hidden rows ([`normalized`],
/// and before its gain [`normalized_bare`]), the gated activation of the
/// intermediate rows ([`gated`]), the embedding of the ids ([`embedded`])
/// and the rotary embedding of the query and the key ([`turned`]); at the
/// hidden width of Llama-3.1-8B the RMS normalization with its gain in
/// binary32 ([`normalized_wide`]); at the intermediate width of GPT-OSS the
/// clamped gated activation ([`clamped`]).
macro_rules! layers {
    ($($size:literal $tokens:literal),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rms_norm_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 896].map(arrive);
            Ok(normalized(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_gated_silu_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 4_864].map(arrive);
            Ok(gated(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_embedding_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 151_936, 896].map(arrive);
            Ok(embedded(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rms_norm_wide_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 4_096].map(arrive);
            Ok(normalized_wide(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rms_normalized_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 896].map(arrive);
            Ok(normalized_bare(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_gated_clamped_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 2_880].map(arrive);
            Ok(clamped(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rotary_embedding_halves_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 14, 2, 64, 32_768].map(arrive);
            let answer =
                turned::<{ Pairing::Halves }>(extent, arrive(1), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rotary_embedding_interleaved_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 14, 2, 64, 32_768].map(arrive);
            let answer =
                turned::<{ Pairing::Interleaved }>(extent, arrive(1), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }
    )+};
}

layers! { "1" 1, "128" 128, "512" 512 }

/// The rotary works of the decoders at the widths of Qwen2.5-0.5B over
/// `tokens` rows of its fourteen query heads of 64 channels, each the basic
/// scenario of one rotary function of the dense set: the turn of the heads
/// ([`rotated`]) and of the hidden rows ([`rotated_heads`]) for each channel
/// pairing, `apply_rotary_pos_emb` ([`waved`]) and the `cos` and `sin`
/// tables of the positions ([`tabled`]).
macro_rules! rotaries {
    ($($size:literal $tokens:literal),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rotary_halves_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 14, 64].map(arrive);
            let answer =
                rotated::<{ Pairing::Halves }>(extent, arrive(1), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rotary_interleaved_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 14, 64].map(arrive);
            let answer =
                rotated::<{ Pairing::Interleaved }>(extent, arrive(1), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rotary_heads_halves_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 14, 64].map(arrive);
            let answer =
                rotated_heads::<{ Pairing::Halves }>(extent, arrive(1), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rotary_heads_interleaved_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 14, 64].map(arrive);
            let answer = rotated_heads::<{ Pairing::Interleaved }>(
                extent,
                arrive(1),
                &ROW,
            );
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rotary_cos_sin_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 14, 64].map(arrive);
            Ok(waved(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rotary_tables_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 32].map(arrive);
            Ok(tabled(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rotary_matrices_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 32].map(arrive);
            Ok(matrixed(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }
    )+};
}

rotaries! { "1" 1, "128" 128, "512" 512 }

/// The load works of the rotary embedding, each the basic scenario of one
/// rotary initialization of the dense set: the powers and the default
/// inverse frequencies of the head dimension `dim` ([`initialized`]).
macro_rules! rotary_initials {
    ($($size:literal $dim:literal),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rotary_powers_f_32_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let initial = <Operand as Layers>::rotary_powers;
            let answer = initialized(arrive($dim), arrive(1), &ROW, initial);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_rotary_frequencies_f_32_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let initial = <Operand as Layers>::rotary_frequencies;
            let answer = initialized(arrive($dim), arrive(1), &ROW, initial);
            Ok(answer.unwrap_or(u64::MAX))
        }
    )+};
}

rotary_initials! { "64" 64, "128" 128 }

/// The Llama 3 inverse frequencies of Llama-3.1-8B ([`scaled_llama3`]).
#[export(namespace = "tensor")]
pub async fn layer_rotary_frequencies_llama3_f_32_128() -> Result<u64> {
    static ROW: Row = Row::new();
    Ok(scaled_llama3(arrive(1), &ROW).unwrap_or(u64::MAX))
}

/// The YaRN inverse frequencies of GPT-OSS-20B ([`scaled_yarn`]).
#[export(namespace = "tensor")]
pub async fn layer_rotary_frequencies_yarn_f_32_64() -> Result<u64> {
    static ROW: Row = Row::new();
    Ok(scaled_yarn(arrive(1), &ROW).unwrap_or(u64::MAX))
}

/// The GPT-OSS and FP8 layer works, each the basic scenario of one layer
/// function of the dense set: the router of 32 experts, top 4 ([`routed`]),
/// the attention of 64 heads of 64 with sinks over `keys` keys
/// ([`sunk`]) and the FP8 linear layer of Llama-3.1-8B, 4096 by 14336 in
/// blocks of 128 ([`quantized`]), over `queries` tokens.
macro_rules! experts_of_layers {
    ($($size:literal $queries:literal $keys:literal),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_route_experts_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$queries, 32, 4].map(arrive);
            Ok(routed(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_attention_sinks_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$queries, $keys, 64, 64].map(arrive);
            Ok(sunk(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_linear_fp8_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$queries, 4_096, 14_336, 128].map(arrive);
            Ok(quantized(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }
    )+};
}

experts_of_layers! { "1_512" 1 512, "128_128" 128 128 }

/// The expert works of GPT-OSS, 32 experts of 2880 channels, top 4, each the
/// basic scenario of one expert function of the dense set over `tokens`
/// tokens: the gate and up projection of one expert
/// ([`expert_projected`]), one whole expert ([`expert_whole`]) and the two
/// routed loops over every expert ([`experts_routed`]).
macro_rules! experts_of_gpt_oss {
    ($($size:literal $tokens:literal),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_expert_linear_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 2_880].map(arrive);
            Ok(expert_projected(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_expert_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 2_880].map(arrive);
            Ok(expert_whole(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_experts_weight_stationary_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 32, 4, 2_880].map(arrive);
            let route = <Operand as Layers>::experts_weight_stationary;
            let answer = experts_routed(extent, arrive(1), &ROW, route);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_experts_activation_stationary_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 32, 4, 2_880].map(arrive);
            let route = <Operand as Layers>::experts_activation_stationary;
            let answer = experts_routed(extent, arrive(1), &ROW, route);
            Ok(answer.unwrap_or(u64::MAX))
        }
    )+};
}

experts_of_gpt_oss! { "1" 1, "128" 128 }

/// The attention works of the decoders at the widths of Qwen2.5-0.5B, each
/// the basic scenario of one layer function of the dense set: `queries`
/// positions over `keys` keys of a cache of `capacity` places (a decode step
/// at one position, a prefill of all its positions): the grouped attention
/// of the two key heads of seven query heads ([`attended`]), the cache
/// write of the step's keys and values ([`cached`]) and the causal mask
/// ([`masked`]).
macro_rules! attentions_of_layers {
    ($($size:literal $queries:literal $keys:literal $capacity:literal),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_attention_biased_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$queries, $keys, 2, 7, 64, $capacity].map(arrive);
            let attend = <Operand as Layers>::attention_biased;
            let answer = attended(extent, arrive(1), &ROW, attend);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_attention_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$queries, $keys, 2, 7, 64, $capacity].map(arrive);
            let attend = <Operand as Layers>::attention;
            let answer = attended(extent, arrive(1), &ROW, attend);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_attention_scores_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$queries, $keys, 2, 7, 64, $capacity].map(arrive);
            Ok(scored(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_attend_values_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$queries, $keys, 2, 7, 64, $capacity].map(arrive);
            Ok(weighed(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_cat_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$queries, 14, 32].map(arrive);
            Ok(joined(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_cache_update_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$queries, 2, 64, $capacity].map(arrive);
            Ok(cached(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_attention_mask_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$queries, $keys].map(arrive);
            Ok(masked(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }
    )+};
}

attentions_of_layers! {
    "1_512" 1 512 640, "128_128" 128 128 256, "512_512" 512 512 640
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

/// The channels of the planes of the framework works.
const PLANES: usize = 32;

/// The BF16 input, the BF16 channel or element statistics, gain and shift,
/// and the BF16 output of one framework work.
struct Framed {
    x: Vec<u16>,
    mean: Vec<u16>,
    spread: Vec<u16>,
    gain: Vec<u16>,
    shift: Vec<u16>,
    y: Vec<u16>,
}

/// The framework state of `count` input elements, `stats` elements of each
/// statistic, gain and shift, and `outputs` output elements.
fn framed(count: usize, stats: usize, outputs: usize) -> Framed {
    Framed {
        x: brain(count, GRID_LEFT, GRID_SCALE),
        mean: brain(stats, GRID_RIGHT, GRID_SCALE),
        spread: brain(stats, GRID_LEVELS, GRID_SCALE),
        gain: brain(stats, GRID_RIGHT, GRID_SCALE),
        shift: brain(stats, GRID_LEFT, GRID_SCALE),
        y: vec![0; outputs],
    }
}

/// The row-major strides of `extents`.
fn strides_of(extents: &[usize]) -> [isize; 6] {
    let mut strides = [0_isize; 6];
    let mut stride = 1_isize;
    for axis in (0..extents.len()).rev() {
        strides[axis] = stride;
        stride *= isize::try_from(extents[axis]).unwrap_or_default();
    }
    strides
}

/// The row-major BF16 view of `values` over `extents`.
fn rows_of(values: &[u16], extents: &[usize]) -> Operand {
    let strides = strides_of(extents);
    let at = kernels::at(values);
    kernels::view(at, Code::Bf16, extents, &strides[..extents.len()])
}

/// The row-major BF16 view of `values` over `extents` for writing.
fn rows_of_mut(values: &mut [u16], extents: &[usize]) -> Operand {
    let strides = strides_of(extents);
    let at = kernels::at_mut(values);
    kernels::view(at, Code::Bf16, extents, &strides[..extents.len()])
}

/// Writes `torch.nn.functional.layer_norm` of `tokens` BF16 rows of `width`
/// elements with a BF16 gain and shift through the layers of the dense set
/// `times` times, and answers the last element of the output.
fn layer_normed(
    [tokens, width]: [usize; 2],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || framed(tokens * width, width, tokens * width);
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let state = unsafe { &mut *row.state(build) };
    let x = rows_of(&state.x, &[tokens, width]);
    let gain = rows_of(&state.gain, &[width]);
    let shift = rows_of(&state.shift, &[width]);
    let out = rows_of_mut(&mut state.y, &[tokens, width]);
    for _ in 0..times {
        let done =
            Layers::layer_norm(out, x, Some(gain), Some(shift), 1, RMS_EPSILON);
        (done == Status::Done).then_some(())?;
    }
    state.y.last().map(|&last| last.into())
}

/// Writes `x · gain + shift` of `tokens` BF16 rows of `width` elements
/// through the layers of the dense set `times` times, and answers the last
/// element of the output.
fn affined(
    [tokens, width]: [usize; 2],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let build = || framed(tokens * width, width, tokens * width);
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let state = unsafe { &mut *row.state(build) };
    let x = rows_of(&state.x, &[tokens, width]);
    let gain = rows_of(&state.gain, &[width]);
    let shift = rows_of(&state.shift, &[width]);
    let out = rows_of_mut(&mut state.y, &[tokens, width]);
    for _ in 0..times {
        let done = Layers::elementwise_affine(out, x, Some(gain), Some(shift));
        (done == Status::Done).then_some(())?;
    }
    state.y.last().map(|&last| last.into())
}

/// The planes of `[1, PLANES, side, side]` BF16 elements.
const fn planes(side: usize) -> [usize; 4] {
    [1, PLANES, side, side]
}

/// Writes `torch.nn.functional.group_norm` of eight groups, or
/// `batch_norm` in evaluation where `batch`, of BF16 planes of `side` by
/// `side` elements with the BF16 statistics, gain and shift of each channel
/// through the layers of the dense set `times` times, and answers the last
/// element of the output.
fn plane_normed(
    [side]: [usize; 1],
    batch: bool,
    times: usize,
    row: &Row,
) -> Option<u64> {
    let count = PLANES * side * side;
    let build = || framed(count, PLANES, count);
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let state = unsafe { &mut *row.state(build) };
    let x = rows_of(&state.x, &planes(side));
    let mean = rows_of(&state.mean, &[PLANES]);
    let spread = rows_of(&state.spread, &[PLANES]);
    let gain = rows_of(&state.gain, &[PLANES]);
    let shift = rows_of(&state.shift, &[PLANES]);
    let out = rows_of_mut(&mut state.y, &planes(side));
    for _ in 0..times {
        let done = match batch {
            true => Layers::batch_norm(
                out,
                x,
                mean,
                spread,
                Some(gain),
                Some(shift),
                1e-5,
            ),
            false => {
                Layers::group_norm(out, x, 8, Some(gain), Some(shift), 1e-5)
            }
        };
        (done == Status::Done).then_some(())?;
    }
    state.y.last().map(|&last| last.into())
}

/// Writes the zero padding of one element around BF16 planes of `side` by
/// `side` elements through the layers of the dense set `times` times, and
/// answers the last element of the output.
fn padded_planes([side]: [usize; 1], times: usize, row: &Row) -> Option<u64> {
    let wide = side + 2;
    let build = || framed(PLANES * side * side, 0, PLANES * wide * wide);
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let state = unsafe { &mut *row.state(build) };
    let x = rows_of(&state.x, &planes(side));
    let out = rows_of_mut(&mut state.y, &planes(wide));
    for _ in 0..times {
        let done = Layers::pad(out, x, 1, 1, 0.0);
        (done == Status::Done).then_some(())?;
    }
    state.y.last().map(|&last| last.into())
}

/// Writes the pooling `POOLING` of two by two windows two apart over BF16
/// planes of `side` by `side` elements through the layers of the dense set
/// `times` times, and answers the last element of the output.
fn pooled_planes<const POOLING: Pooling>(
    [side]: [usize; 1],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let half = side / 2;
    let build = || framed(PLANES * side * side, 0, PLANES * half * half);
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let state = unsafe { &mut *row.state(build) };
    let x = rows_of(&state.x, &planes(side));
    let out = rows_of_mut(&mut state.y, &planes(half));
    for _ in 0..times {
        let done = Layers::pool::<POOLING>(out, x, 2, 2, 2, 2, 0, 0, 1, 1);
        (done == Status::Done).then_some(())?;
    }
    state.y.last().map(|&last| last.into())
}

/// Writes the convolution of BF16 planes of `side` by `side` elements by
/// `PLANES` BF16 kernels of three by three over every channel, padded by
/// one, plus a BF16 bias, through the layers of the dense set `times`
/// times, and answers the last element of the output.
fn convolved_planes(
    [side]: [usize; 1],
    times: usize,
    row: &Row,
) -> Option<u64> {
    let count = PLANES * side * side;
    let build = || framed(count, PLANES * PLANES * 9, count);
    // SAFETY: one work runs at a time, and its row is reached by it alone.
    let state = unsafe { &mut *row.state(build) };
    let x = rows_of(&state.x, &planes(side));
    let kernel = rows_of(&state.gain, &[PLANES, PLANES, 3, 3]);
    let bias = rows_of(&state.shift, &[PLANES]);
    let out = rows_of_mut(&mut state.y, &planes(side));
    for _ in 0..times {
        let done =
            Layers::conv(out, x, kernel, Some(bias), 1, 1, 1, 1, 1, 1, 1);
        (done == Status::Done).then_some(())?;
    }
    state.y.last().map(|&last| last.into())
}

/// The framework works of the layers of `torch.nn` over `tokens` rows at
/// the hidden width of Qwen2.5-0.5B, each the basic scenario of one layer
/// function of the dense set: the layer normalization ([`layer_normed`])
/// and the per-element gain and shift ([`affined`]).
macro_rules! framework_rows {
    ($($size:literal $tokens:literal),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_layer_norm_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 896].map(arrive);
            Ok(layer_normed(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_elementwise_affine_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$tokens, 896].map(arrive);
            Ok(affined(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }
    )+};
}

framework_rows! { "1" 1, "128" 128, "512" 512 }

/// The framework works over `[1, PLANES, side, side]` BF16 planes, each the
/// basic scenario of one layer function of the dense set: the group and the
/// batch normalization ([`plane_normed`]), the padding ([`padded_planes`]),
/// both poolings ([`pooled_planes`]) and the convolution
/// ([`convolved_planes`]).
macro_rules! framework_planes {
    ($($size:literal $side:literal),+) => {$(
        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_group_norm_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$side].map(arrive);
            Ok(plane_normed(extent, false, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_batch_norm_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$side].map(arrive);
            Ok(plane_normed(extent, true, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_pad_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$side].map(arrive);
            Ok(padded_planes(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_pool_max_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$side].map(arrive);
            let answer =
                pooled_planes::<{ Pooling::Max }>(extent, arrive(1), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_pool_average_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$side].map(arrive);
            let answer =
                pooled_planes::<{ Pooling::Average }>(extent, arrive(1), &ROW);
            Ok(answer.unwrap_or(u64::MAX))
        }

        #[export(namespace = "tensor")]
        pub async fn ${concat("layer_conv_bf_16_", $size)}() -> Result<u64> {
            static ROW: Row = Row::new();
            let extent = [$side].map(arrive);
            Ok(convolved_planes(extent, arrive(1), &ROW).unwrap_or(u64::MAX))
        }
    )+};
}

framework_planes! { "16" 16, "32" 32, "64" 64 }
