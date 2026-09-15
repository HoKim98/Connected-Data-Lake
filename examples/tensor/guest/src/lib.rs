//! The same kernels, compiled by the PolyASM Rust toolchain.
#![feature(specialization)]
#![expect(
    incomplete_features,
    reason = "tensor storage uses nightly specialization"
)]
#![no_std]

mod kernels;
#[path = "../../../../crates/wasm-direct-core/src/math/mod.rs"]
pub mod math;

use math::consts::*;

/// Materialize and consume every output element on all guest backends.
/// Volatile reads prevent dead-store elimination of unobserved matrix cells.
fn checksum(output: &[u32]) -> u32 {
    output.iter().fold(U32_ZERO, |sum, value| {
        // SAFETY: each reference denotes a live, aligned initialized element.
        sum.wrapping_add(unsafe { core::ptr::read_volatile(value) })
    })
}

#[cfg(any(
    target_abi = "polyasm",
    target_arch = "wasm32",
    target_arch = "nvptx64"
))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

/// Runtime seed prevents constant folding the benchmark workload away.
#[unsafe(no_mangle)]
pub fn tensor_matmul(seed: u32) -> u32 {
    let left = [seed; BENCH_LEN];
    let right = [BENCH_RIGHT; BENCH_LEN];
    let mut output = [seed.wrapping_add(BENCH_RIGHT); BENCH_LEN];
    kernels::multiply(&left, &right, &mut output);
    checksum(&output)
}

/// A no-argument entry also runs through CPU executables and device launchers.
#[unsafe(no_mangle)]
pub fn polyasm_entry() -> u32 {
    let seed = BENCH_LEFT;
    // SAFETY: the local seed is initialized, aligned and still alive.
    let seed = unsafe { core::ptr::read_volatile(&seed) };
    tensor_matmul(seed)
}

#[unsafe(no_mangle)]
pub fn tensor_fused(seed: u32) -> u32 {
    let left = [seed; BENCH_LEN];
    let right = [BENCH_RIGHT; BENCH_LEN];
    let mut output = [seed.wrapping_add(BENCH_RIGHT); BENCH_LEN];
    kernels::fused(&left, &right, &mut output, seed);
    checksum(&output)
}

#[unsafe(no_mangle)]
pub fn tensor_dot(seed: u32) -> u32 {
    kernels::product(&[seed; BENCH_LEN], &[BENCH_RIGHT; BENCH_LEN])
        .unwrap_or(U32_ZERO)
}

#[unsafe(no_mangle)]
pub fn tensor_cube(seed: u32) -> u32 {
    kernels::cube(&[seed; BENCH_CUBE_LEN]).unwrap_or(U32_ZERO)
}

#[unsafe(no_mangle)]
pub fn tensor_hypercube(seed: u32) -> u32 {
    kernels::hypercube(&[seed; BENCH_HYPERCUBE_LEN]).unwrap_or(U32_ZERO)
}

/// Validates full results before reducing success to a process exit status.
#[unsafe(no_mangle)]
pub fn tensor_verify() -> u32 {
    for seed in BENCH_SEEDS {
        // SAFETY: the initialized local remains live for this read.
        let seed = unsafe { core::ptr::read_volatile(&seed) };
        if tensor_matmul(seed)
            != seed * BENCH_RIGHT * BENCH_EDGE as u32 * BENCH_LEN as u32
            || tensor_fused(seed)
                != (seed * seed + BENCH_RIGHT) * BENCH_LEN as u32
            || tensor_dot(seed) != seed * BENCH_RIGHT * BENCH_LEN as u32
            || tensor_cube(seed) != seed * BENCH_CUBE_LEN as u32
            || tensor_hypercube(seed) != seed * BENCH_HYPERCUBE_LEN as u32
        {
            return U32_ZERO;
        }
    }
    BENCH_VERIFIED
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_outputs_contribute_to_results() {
        assert_eq!(tensor_verify(), BENCH_VERIFIED);
        for seed in BENCH_SEEDS {
            assert_eq!(
                tensor_matmul(seed),
                seed * BENCH_RIGHT * BENCH_EDGE as u32 * BENCH_LEN as u32
            );
            assert_eq!(
                tensor_fused(seed),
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
