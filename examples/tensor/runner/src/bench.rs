//! Portable benchmark task using core clock builtins.
#![no_std]
#![feature(generic_const_exprs)]
#![expect(incomplete_features, reason = "cross-crate tensor const expressions")]

#[path = "../../guest/src/kernels.rs"]
mod kernels;
pub use wasm_direct_core::math;

use core::hint::black_box;
use math::consts::*;
use wasm_direct_core::builtins::clock;

/// Returns measurements independently of the optional tracing subscriber.
/// Wall-clock regressions are rejected; the builtin is not monotonic.
pub async fn run()
-> Result<[Option<Measurement>; BENCH_OPERATIONS], &'static str> {
    let mut measurements = [None; BENCH_OPERATIONS];
    let left = [BENCH_LEFT; BENCH_LEN];
    let right = [BENCH_RIGHT; BENCH_LEN];
    let cube = [BENCH_LEFT; BENCH_CUBE_LEN];
    let hypercube = [BENCH_LEFT; BENCH_HYPERCUBE_LEN];
    let mut output = [U32_ZERO; BENCH_LEN];
    for (index, name) in [
        "fused",
        "dot",
        "matmul",
        "cube-reduce",
        "hypercube-permute-reduce",
    ]
    .into_iter()
    .enumerate()
    {
        let start =
            clock::wall_clock_now().await.map_err(|_| "clock failed")?;
        for _ in ZERO..BENCH_ITERATIONS {
            match name {
                "fused" => {
                    kernels::fused(
                        black_box(&left),
                        black_box(&right),
                        black_box(&mut output),
                        black_box(BENCH_LEFT),
                    )
                    .unwrap();
                    black_box(&output);
                }
                "dot" => {
                    black_box(
                        kernels::product(black_box(&left), black_box(&right))
                            .unwrap(),
                    );
                }
                "matmul" => {
                    kernels::multiply(
                        black_box(&left),
                        black_box(&right),
                        black_box(&mut output),
                    )
                    .unwrap();
                    black_box(&output);
                }
                "cube-reduce" => {
                    black_box(kernels::cube(black_box(&cube)).unwrap());
                }
                _ => {
                    black_box(
                        kernels::hypercube(black_box(&hypercube)).unwrap(),
                    );
                }
            }
        }
        let end = clock::wall_clock_now().await.map_err(|_| "clock failed")?;
        let elapsed_nanoseconds = end
            .as_nanosecond()
            .checked_sub(start.as_nanosecond())
            .filter(|elapsed| *elapsed >= ZERO as i128)
            .ok_or("clock moved backwards")?;
        measurements[index] = Some(Measurement {
            name,
            elapsed_nanoseconds,
        });
        #[cfg(feature = "tracing")]
        ::tracing::info!(
            name,
            iterations = BENCH_ITERATIONS,
            elapsed_nanoseconds,
            "tensor benchmark completed"
        );
    }
    kernels::multiply(&left, &right, &mut output).unwrap();
    assert!(output.iter().all(|&value| value
        == BENCH_LEFT * BENCH_RIGHT * u32::try_from(BENCH_EDGE).unwrap()));
    assert_eq!(
        kernels::product(&left, &right),
        Some(BENCH_LEFT * BENCH_RIGHT * u32::try_from(BENCH_LEN).unwrap())
    );
    assert_eq!(
        kernels::cube(&cube),
        Some(BENCH_LEFT * u32::try_from(BENCH_CUBE_LEN).unwrap())
    );
    assert_eq!(
        kernels::hypercube(&hypercube),
        Some(BENCH_LEFT * u32::try_from(BENCH_HYPERCUBE_LEN).unwrap())
    );
    kernels::fused(&left, &right, &mut output, BENCH_LEFT).unwrap();
    assert!(
        output
            .iter()
            .all(|&value| value == BENCH_LEFT * BENCH_LEFT + BENCH_RIGHT)
    );
    Ok(measurements)
}

#[derive(Copy, Clone, Debug)]
pub struct Measurement {
    pub name: &'static str,
    pub elapsed_nanoseconds: i128,
}
