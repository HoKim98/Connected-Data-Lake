//! The five tensor kernels and the seeded workloads every lane runs.
//!
//! Each workload takes its seed at run time, so the compiler keeps the whole
//! computation, and sums every output element through a volatile read, so
//! every cell of a matrix output reaches the answer.

use wasm_direct_core::math::{
    consts::{
        BENCH_CUBE_LEN, BENCH_EDGE, BENCH_HYPERCUBE_LEN, BENCH_LEN,
        BENCH_RIGHT, BENCH_SEEDS, CUBE_RANK, HYPERCUBE_RANK, HYPERCUBE_REVERSE,
        MATRIX_RANK, TILE_EDGE, U32_ZERO,
    },
    shape::{Hypercube, Static},
    tensor::{Tensor, dot, matmul},
};

/// Reduces a permuted rank-four hypercube.
#[inline(always)]
pub fn hypercube(input: &[u32; BENCH_HYPERCUBE_LEN]) -> Option<u32> {
    Tensor::<HYPERCUBE_RANK, _, _, Hypercube<Static<BENCH_EDGE>>>::new(
        input,
        &[BENCH_EDGE; HYPERCUBE_RANK],
    )?
    .permute(&HYPERCUBE_REVERSE)?
    .fold(None, u32::wrapping_add)
}

/// Reduces a rank-three cube.
#[inline(always)]
pub fn cube(input: &[u32; BENCH_CUBE_LEN]) -> Option<u32> {
    Tensor::<CUBE_RANK, _, _, Hypercube<Static<BENCH_EDGE>>>::new(
        input,
        &[BENCH_EDGE; CUBE_RANK],
    )?
    .fold(None, u32::wrapping_add)
}

/// Answers the dot product of two square matrices.
#[inline(always)]
pub fn product(
    left: &[u32; BENCH_LEN],
    right: &[u32; BENCH_LEN],
) -> Option<u32> {
    let left =
        Tensor::<MATRIX_RANK, _, _>::new(left, &[BENCH_EDGE; MATRIX_RANK])?;
    let right =
        Tensor::<MATRIX_RANK, _, _>::new(right, &[BENCH_EDGE; MATRIX_RANK])?;
    dot(&left, &right, None)
}

/// Multiplies two square matrices through accumulator tiles.
#[inline(always)]
pub fn multiply(
    left: &[u32; BENCH_LEN],
    right: &[u32; BENCH_LEN],
    output: &mut [u32; BENCH_LEN],
) -> Option<()> {
    let left =
        Tensor::<MATRIX_RANK, _, _>::new(left, &[BENCH_EDGE; MATRIX_RANK])?;
    let right =
        Tensor::<MATRIX_RANK, _, _>::new(right, &[BENCH_EDGE; MATRIX_RANK])?;
    let mut output =
        Tensor::<MATRIX_RANK, _, _>::new(output, &[BENCH_EDGE; MATRIX_RANK])?;
    matmul::<TILE_EDGE, _, _, _, _, _, _, _, _, _, _, _>(
        &left,
        &right,
        &mut output,
        U32_ZERO,
        |a, b| a.wrapping_mul(*b),
        u32::wrapping_add,
    )
}

/// Writes `left * scale + right` into `output` element by element.
#[inline(always)]
pub fn fused(
    left: &[u32; BENCH_LEN],
    right: &[u32; BENCH_LEN],
    output: &mut [u32; BENCH_LEN],
    scale: u32,
) -> Option<()> {
    let left =
        Tensor::<MATRIX_RANK, _, _>::new(left, &[BENCH_EDGE; MATRIX_RANK])?;
    let right =
        Tensor::<MATRIX_RANK, _, _>::new(right, &[BENCH_EDGE; MATRIX_RANK])?;
    let mut output =
        Tensor::<MATRIX_RANK, _, _>::new(output, &[BENCH_EDGE; MATRIX_RANK])?;
    left.zip_into(&right, &mut output, |a, b| {
        a.wrapping_mul(scale).wrapping_add(*b)
    })
}

/// Sums every element of `output` through volatile reads.
fn total(output: &[u32]) -> u32 {
    output.iter().fold(U32_ZERO, |sum, value| {
        // SAFETY: each reference names a live, aligned, initialized element.
        sum.wrapping_add(unsafe { core::ptr::read_volatile(value) })
    })
}

/// The matrix product workload of one seed.
pub fn seeded_matmul(seed: u32) -> u32 {
    let left = [seed; BENCH_LEN];
    let right = [BENCH_RIGHT; BENCH_LEN];
    let mut output = [seed.wrapping_add(BENCH_RIGHT); BENCH_LEN];
    match multiply(&left, &right, &mut output) {
        Some(()) => total(&output),
        None => U32_ZERO,
    }
}

/// The fused arithmetic workload of one seed.
pub fn seeded_fused(seed: u32) -> u32 {
    let left = [seed; BENCH_LEN];
    let right = [BENCH_RIGHT; BENCH_LEN];
    let mut output = [seed.wrapping_add(BENCH_RIGHT); BENCH_LEN];
    match fused(&left, &right, &mut output, seed) {
        Some(()) => total(&output),
        None => U32_ZERO,
    }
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

/// Sums all five workloads over every benchmark seed.
///
/// The compiler-selected PolyASM entry answers this number, so a CPU
/// machine, an RTL simulation and a GPU launch each report it beside the
/// native value of the same function.
pub fn combined() -> u32 {
    BENCH_SEEDS.iter().fold(U32_ZERO, |sum, seed| {
        // SAFETY: the reference names a live, aligned, initialized seed.
        let seed = unsafe { core::ptr::read_volatile(seed) };
        sum.wrapping_add(seeded_matmul(seed))
            .wrapping_add(seeded_fused(seed))
            .wrapping_add(seeded_dot(seed))
            .wrapping_add(seeded_cube(seed))
            .wrapping_add(seeded_hypercube(seed))
    })
}
