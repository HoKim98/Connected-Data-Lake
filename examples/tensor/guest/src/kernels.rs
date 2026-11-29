//! The five tensor kernels and their seeded workloads.
//!
//! Each workload fills its inputs from one seed, runs its kernel and sums
//! every output element, so every cell of a matrix output reaches the
//! answer. Every kernel reaches the extension instruction sets through the
//! traits wasm-direct-core redistributes: the products, the dot products,
//! the sums and the scaled sums of the matrix set, and the folds of the
//! dense set over a strided view.

use core::ops::{Add, Mul};

use wasm_direct_core::math::{
    dense::{
        Folds, Operand,
        consts::{Code, Fold, RANK, Status, Width},
    },
    math::Tolerance,
    matrix::{Axpy, Dot, Shape, Sum},
    tensor::Gemm,
};

use crate::consts::{
    BENCH_CUBE_LEN, BENCH_EDGE, BENCH_HYPERCUBE_LEN, BENCH_LEN, BENCH_RIGHT,
    HYPERCUBE_RANK, U32_ZERO,
};

/// An element type of the kernels: its encoding in a strided view and the
/// exact products, sums and scaled sums of the matrix set.
pub trait Scalar:
    Copy
    + Default
    + Add<Output = Self>
    + Mul<Output = Self>
    + Axpy
    + Dot<{ Tolerance::Exact }>
    + for<'a> Gemm<
        { Tolerance::Exact },
        Factor = Self,
        Sum = Self,
        Weights<'a> = &'a [Self],
    > + Sum<{ Tolerance::Exact }>
{
    /// The encoding of this type in a strided view.
    const CODE: Code;

    /// Writes the sum of `x` over the axes `axes` into `y` through the fold
    /// of the dense set at the width of this type.
    fn fold(y: Operand, x: Operand, axes: u64) -> Status;
}

impl Scalar for i32 {
    const CODE: Code = Code::I32;

    fn fold(y: Operand, x: Operand, axes: u64) -> Status {
        Folds::<{ Fold::Sum }, { Width::Single }>::fold(y, x, axes)
    }
}

impl Scalar for i64 {
    const CODE: Code = Code::I64;

    fn fold(y: Operand, x: Operand, axes: u64) -> Status {
        Folds::<{ Fold::Sum }, { Width::Double }>::fold(y, x, axes)
    }
}

impl Scalar for f32 {
    const CODE: Code = Code::F32;

    fn fold(y: Operand, x: Operand, axes: u64) -> Status {
        Folds::<{ Fold::Sum }, { Width::Single }>::fold(y, x, axes)
    }
}

impl Scalar for f64 {
    const CODE: Code = Code::F64;

    fn fold(y: Operand, x: Operand, axes: u64) -> Status {
        Folds::<{ Fold::Sum }, { Width::Double }>::fold(y, x, axes)
    }
}

/// Answers the address of the first element of `values`.
pub fn at<T>(values: &[T]) -> u64 {
    u64::try_from(values.as_ptr().expose_provenance()).unwrap_or_default()
}

/// Answers the address of the first element of `values`, written through.
pub fn at_mut<T>(values: &mut [T]) -> u64 {
    u64::try_from(values.as_mut_ptr().expose_provenance()).unwrap_or_default()
}

/// Answers the strided view at `address` of `encoding` over `extents`, each
/// axis `strides` elements from the next index.
pub fn view(
    address: u64,
    encoding: Code,
    extents: &[usize],
    strides: &[isize],
) -> Operand {
    let mut view = Operand {
        address,
        encoding,
        rank: extents.len(),
        extents: [1; RANK],
        strides: [0; RANK],
    };
    view.extents[..extents.len()].copy_from_slice(extents);
    view.strides[..strides.len()].copy_from_slice(strides);
    view
}

/// Writes the product of an `m` by `k` and a `k` by `n` row-major matrix
/// into `c`.
pub fn matmul<T: Scalar>([m, k, n]: [usize; 3], a: &[T], b: &[T], c: &mut [T]) {
    let shape = Shape {
        rows: m,
        columns: n,
        depth: k,
        strides: [k, n, n],
    };
    <T as Gemm<{ Tolerance::Exact }>>::gemm(shape, a, b, c);
}

/// Writes `a * scale + b` into `c` element by element.
pub fn fuse<T: Scalar>(a: &[T], b: &[T], c: &mut [T], scale: T) {
    <T as Axpy>::axpy_to(scale, a, b, c);
}

/// Answers the dot product of `a` and `b`.
pub fn dot<T: Scalar>(a: &[T], b: &[T]) -> T {
    <T as Dot<{ Tolerance::Exact }>>::dot(a, b)
}

/// Answers the sum of every element of `a`.
pub fn sum<T: Scalar>(a: &[T]) -> T {
    <T as Sum<{ Tolerance::Exact }>>::sum(a)
}

/// Answers the sum of the hypercube of edge `edge` at `a` read with its axes
/// reversed, through the fold of the dense set.
pub fn reversed<T: Scalar>(a: &[T], edge: usize) -> Option<T> {
    let extents = [edge; HYPERCUBE_RANK];
    let step = isize::try_from(edge).ok()?;
    let strides = [1, step, step * step, step * step * step];
    let x = view(at(a), T::CODE, &extents, &strides);
    let mut total = [T::default()];
    let to = at_mut(&mut total);
    let y = view(to, T::CODE, &[1; HYPERCUBE_RANK], &[0; HYPERCUBE_RANK]);
    let done = T::fold(y, x, (1 << HYPERCUBE_RANK) - 1) == Status::Done;
    done.then_some(total[0])
}

/// Answers `values` as signed words of the same bits.
fn signed<const N: usize>(values: &[u32; N]) -> &[i32; N] {
    // SAFETY: a 32-bit word reads as a signed word of the same bits, of the
    // same size and alignment, so the array reads in place with no copy.
    unsafe { &*core::ptr::from_ref(values).cast::<[i32; N]>() }
}

/// Answers `values` as signed words of the same bits, written in place.
fn signed_mut<const N: usize>(values: &mut [u32; N]) -> &mut [i32; N] {
    // SAFETY: as for [`signed`], the array held for writing.
    unsafe { &mut *core::ptr::from_mut(values).cast::<[i32; N]>() }
}

/// Reduces a permuted rank-four hypercube.
pub fn hypercube(input: &[u32; BENCH_HYPERCUBE_LEN]) -> Option<u32> {
    reversed(signed(input), BENCH_EDGE).map(i32::cast_unsigned)
}

/// Reduces a rank-three cube.
pub fn cube(input: &[u32; BENCH_CUBE_LEN]) -> Option<u32> {
    Some(sum(signed(input)).cast_unsigned())
}

/// Answers the dot product of two square matrices.
pub fn product(
    left: &[u32; BENCH_LEN],
    right: &[u32; BENCH_LEN],
) -> Option<u32> {
    Some(dot(signed(left), signed(right)).cast_unsigned())
}

/// Multiplies two square matrices through the product of the matrix set.
pub fn multiply(
    left: &[u32; BENCH_LEN],
    right: &[u32; BENCH_LEN],
    output: &mut [u32; BENCH_LEN],
) -> Option<()> {
    let product = signed_mut(output);
    matmul([BENCH_EDGE; 3], signed(left), signed(right), product);
    Some(())
}

/// Writes `left * scale + right` into `output` element by element.
pub fn fused(
    left: &[u32; BENCH_LEN],
    right: &[u32; BENCH_LEN],
    output: &mut [u32; BENCH_LEN],
    scale: u32,
) -> Option<()> {
    fuse(
        signed(left),
        signed(right),
        signed_mut(output),
        scale.cast_signed(),
    );
    Some(())
}

/// Sums every element of `output`.
fn total(output: &[u32]) -> u32 {
    // SAFETY: a 32-bit word reads as a signed word of the same bits, of the
    // same size and alignment, so the words read in place.
    let words: &[i32] = unsafe {
        core::slice::from_raw_parts(output.as_ptr().cast(), output.len())
    };
    // The wrapping sum of words answers one value in any order, so the sum
    // of the matrix set over its lanes answers the bits of the fold.
    <i32 as Sum<{ Tolerance::Exact }>>::sum(words).cast_unsigned()
}

/// The matrix product workload of one seed.
pub fn seeded_matmul(seed: u32) -> u32 {
    let left = [seed; BENCH_LEN];
    let right = [BENCH_RIGHT; BENCH_LEN];
    let mut output = [seed.wrapping_add(BENCH_RIGHT); BENCH_LEN];
    multiply(&left, &right, &mut output).map_or(U32_ZERO, |()| total(&output))
}

/// The fused arithmetic workload of one seed.
pub fn seeded_fused(seed: u32) -> u32 {
    let left = [seed; BENCH_LEN];
    let right = [BENCH_RIGHT; BENCH_LEN];
    let mut output = [seed.wrapping_add(BENCH_RIGHT); BENCH_LEN];
    fused(&left, &right, &mut output, seed)
        .map_or(U32_ZERO, |()| total(&output))
}

/// The dot product workload of one seed.
pub fn seeded_dot(seed: u32) -> u32 {
    product(&[seed; BENCH_LEN], &[BENCH_RIGHT; BENCH_LEN]).unwrap_or(U32_ZERO)
}

/// The cube reduction workload of one seed.
pub fn seeded_cube(seed: u32) -> u32 {
    cube(&[seed; BENCH_CUBE_LEN]).unwrap_or(U32_ZERO)
}

/// The permuted hypercube reduction workload of one seed.
pub fn seeded_hypercube(seed: u32) -> u32 {
    hypercube(&[seed; BENCH_HYPERCUBE_LEN]).unwrap_or(U32_ZERO)
}
