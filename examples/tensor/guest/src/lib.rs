//! The same kernels, compiled by the PolyASM Rust toolchain.
#![feature(generic_const_exprs, type_alias_impl_trait)]
#![expect(incomplete_features, reason = "cross-crate tensor const expressions")]
#![no_std]

mod kernels;
pub use wasm_direct_core::math;

use math::consts::*;
use wasm_direct_core::{export, result::Result};

/// Materialize and consume every output element on all guest backends.
/// Volatile reads prevent dead-store elimination of unobserved matrix cells.
fn checksum(output: &[u32]) -> u32 {
    output.iter().fold(U32_ZERO, |sum, value| {
        // SAFETY: each reference denotes a live, aligned initialized element.
        sum.wrapping_add(unsafe { core::ptr::read_volatile(value) })
    })
}

/// Runtime seed prevents constant folding the benchmark workload away.
pub fn matmul(seed: u32) -> u32 {
    let left = [seed; BENCH_LEN];
    let right = [BENCH_RIGHT; BENCH_LEN];
    let mut output = [seed.wrapping_add(BENCH_RIGHT); BENCH_LEN];
    kernels::multiply(&left, &right, &mut output);
    checksum(&output)
}

pub fn fused(seed: u32) -> u32 {
    let left = [seed; BENCH_LEN];
    let right = [BENCH_RIGHT; BENCH_LEN];
    let mut output = [seed.wrapping_add(BENCH_RIGHT); BENCH_LEN];
    kernels::fused(&left, &right, &mut output, seed);
    checksum(&output)
}

pub fn dot(seed: u32) -> u32 {
    kernels::product(&[seed; BENCH_LEN], &[BENCH_RIGHT; BENCH_LEN])
        .unwrap_or(U32_ZERO)
}

pub fn cube(seed: u32) -> u32 {
    kernels::cube(&[seed; BENCH_CUBE_LEN]).unwrap_or(U32_ZERO)
}

pub fn hypercube(seed: u32) -> u32 {
    kernels::hypercube(&[seed; BENCH_HYPERCUBE_LEN]).unwrap_or(U32_ZERO)
}

/// Checks full results and reduces success to `BENCH_VERIFIED`.
pub fn verify() -> u32 {
    for seed in BENCH_SEEDS {
        // SAFETY: the initialized local remains live for this read.
        let seed = unsafe { core::ptr::read_volatile(&seed) };
        if matmul(seed)
            != seed * BENCH_RIGHT * BENCH_EDGE as u32 * BENCH_LEN as u32
            || fused(seed) != (seed * seed + BENCH_RIGHT) * BENCH_LEN as u32
            || dot(seed) != seed * BENCH_RIGHT * BENCH_LEN as u32
            || cube(seed) != seed * BENCH_CUBE_LEN as u32
            || hypercube(seed) != seed * BENCH_HYPERCUBE_LEN as u32
        {
            return U32_ZERO;
        }
    }
    BENCH_VERIFIED
}

/// The compiler-selected entry runs every kernel check, so CPU executables,
/// RTL simulation and device launchers reach it through its record alone.
pub fn polyasm_entry() -> u32 {
    verify()
}

/// Work `tensor-matmul`: tiled matrix multiplication checksum.
#[export]
pub async fn tensor_matmul(seed: u32) -> Result<u32> {
    Ok(matmul(seed))
}

/// Work `tensor-fused`: fused zip arithmetic checksum.
#[export]
pub async fn tensor_fused(seed: u32) -> Result<u32> {
    Ok(fused(seed))
}

/// Work `tensor-dot`: dot product.
#[export]
pub async fn tensor_dot(seed: u32) -> Result<u32> {
    Ok(dot(seed))
}

/// Work `tensor-cube`: cube reduction.
#[export]
pub async fn tensor_cube(seed: u32) -> Result<u32> {
    Ok(cube(seed))
}

/// Work `tensor-hypercube`: permuted hypercube reduction.
#[export]
pub async fn tensor_hypercube(seed: u32) -> Result<u32> {
    Ok(hypercube(seed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_outputs_contribute_to_results() {
        assert_eq!(polyasm_entry(), BENCH_VERIFIED);
        for seed in BENCH_SEEDS {
            assert_eq!(
                matmul(seed),
                seed * BENCH_RIGHT * BENCH_EDGE as u32 * BENCH_LEN as u32
            );
            assert_eq!(
                fused(seed),
                (seed * seed + BENCH_RIGHT) * BENCH_LEN as u32
            );
        }
        let mut output = [U32_ZERO; BENCH_LEN];
        for index in ZERO..BENCH_LEN {
            output[index] = BENCH_RIGHT;
            assert_eq!(checksum(&output), (index + ONE) as u32 * BENCH_RIGHT);
        }
    }
}

// The host runner and HTTP service use the same inference implementation.
#[cfg(feature = "inference")]
extern crate alloc;
#[cfg(feature = "inference")]
#[path = "../../../../services/ai-inference/chat/src/consts.rs"]
pub mod consts;
#[cfg(feature = "inference")]
#[path = "../../../../services/ai-inference/chat/src/engine.rs"]
pub mod engine;
#[cfg(feature = "inference")]
#[path = "../../../../services/ai-inference/chat/src/model.rs"]
mod model;
