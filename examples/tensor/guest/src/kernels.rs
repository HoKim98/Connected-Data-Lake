//! Shared native and PolyASM kernels; all inputs are supplied at runtime.

use crate::math::{
    consts::{
        BENCH_CUBE_LEN, BENCH_EDGE, BENCH_LEN, CUBE_RANK, MATRIX_RANK,
        TILE_EDGE, U32_ZERO,
    },
    shape::{Hypercube, Static},
    tensor::{Tensor, dot, matmul},
};

#[inline(always)]
pub fn hypercube(
    input: &[u32; crate::math::consts::BENCH_HYPERCUBE_LEN],
) -> Option<u32> {
    use crate::math::consts::{HYPERCUBE_RANK, HYPERCUBE_REVERSE};
    let tensor =
        Tensor::<HYPERCUBE_RANK, _, _, Hypercube<Static<BENCH_EDGE>>>::new(
            input,
            &[BENCH_EDGE; HYPERCUBE_RANK],
        )?;
    tensor
        .permute(&HYPERCUBE_REVERSE)?
        .fold(None, u32::wrapping_add)
}

#[inline(always)]
pub fn cube(input: &[u32; BENCH_CUBE_LEN]) -> Option<u32> {
    let tensor = Tensor::<CUBE_RANK, _, _, Hypercube<Static<BENCH_EDGE>>>::new(
        input,
        &[BENCH_EDGE; CUBE_RANK],
    )?;
    tensor.fold(None, u32::wrapping_add)
}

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
