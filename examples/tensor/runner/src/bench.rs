//! Native measurements of the tensor kernels, the SwiGLU classifier and
//! cached grouped-query attention.

use std::{hint::black_box, io::Write, time::Instant};

use clap::Args;
use wasm_direct_core::{
    error::ErrorKind,
    math::{
        attention::{KeyValue, KvCache},
        consts::{
            BENCH_CUBE_LEN, BENCH_EDGE, BENCH_HYPERCUBE_LEN, BENCH_ITERATIONS,
            BENCH_LEFT, BENCH_LEN, BENCH_RIGHT, F32_ONE, F32_ZERO,
            HYPERCUBE_RANK, MATRIX_RANK, NN_CLASSES, NN_HIDDEN, NN_SCALE,
            NN_WIDTH, TILE_EDGE, U32_ZERO, ZERO,
        },
        neural::{SwiGlu, classify, silu},
        sampling::argmax,
        tensor::Tensor,
    },
    result::Result,
};
use wasm_direct_example_tensor_guest::{elementary, kernels};

use crate::consts::{ATTENTION, KERNELS, SWIGLU, SWIGLU_PROJECTIONS};

/// Options of the native measurements.
#[derive(Clone, Debug, Args)]
pub struct Bench {
    /// Repetitions of each timed workload.
    #[arg(long, default_value_t = BENCH_ITERATIONS)]
    iterations: usize,
}

impl Default for Bench {
    fn default() -> Self {
        Self {
            iterations: BENCH_ITERATIONS,
        }
    }
}

/// Answers the nanoseconds `iterations` runs of `body` take.
pub fn time(iterations: usize, mut body: impl FnMut()) -> u128 {
    let start = Instant::now();
    for _ in ZERO..iterations {
        body();
    }
    start.elapsed().as_nanos()
}

/// Answers `index` as a float; every index here stays below 2^16.
pub fn level(index: usize) -> f32 {
    u16::try_from(index).map_or(f32::MAX, f32::from)
}

impl Bench {
    /// Writes one JSON line per measurement.
    pub fn run(&self, output: &mut dyn Write) -> Result<()> {
        let Self { iterations } = *self;
        let left = [BENCH_LEFT; BENCH_LEN];
        let right = [BENCH_RIGHT; BENCH_LEN];
        let cube = [BENCH_LEFT; BENCH_CUBE_LEN];
        let hypercube = [BENCH_LEFT; BENCH_HYPERCUBE_LEN];
        let mut product = [U32_ZERO; BENCH_LEN];
        let [fused, dot, matmul, cube_reduce, hypercube_reduce] = KERNELS;
        let rows = [
            (
                fused,
                time(iterations, || {
                    black_box(kernels::fused(
                        black_box(&left),
                        black_box(&right),
                        black_box(&mut product),
                        black_box(BENCH_LEFT),
                    ));
                    black_box(&product);
                }),
                kernels::seeded_fused(BENCH_LEFT),
            ),
            (
                dot,
                time(iterations, || {
                    black_box(kernels::product(
                        black_box(&left),
                        black_box(&right),
                    ));
                }),
                kernels::seeded_dot(BENCH_LEFT),
            ),
            (
                matmul,
                time(iterations, || {
                    black_box(kernels::multiply(
                        black_box(&left),
                        black_box(&right),
                        black_box(&mut product),
                    ));
                    black_box(&product);
                }),
                kernels::seeded_matmul(BENCH_LEFT),
            ),
            (
                cube_reduce,
                time(iterations, || {
                    black_box(kernels::cube(black_box(&cube)));
                }),
                kernels::seeded_cube(BENCH_LEFT),
            ),
            (
                hypercube_reduce,
                time(iterations, || {
                    black_box(kernels::hypercube(black_box(&hypercube)));
                }),
                kernels::seeded_hypercube(BENCH_LEFT),
            ),
        ];
        for (name, elapsed_nanoseconds, value) in rows {
            ::wasm_direct_core::tracing::info!(
                name,
                iterations,
                elapsed_nanoseconds,
                value,
                "tensor kernel measured"
            );
            writeln!(
                output,
                "{{\"measurement\":\"{name}\",\"iterations\":{iterations},\
                 \"elapsed_nanoseconds\":{elapsed_nanoseconds},\
                 \"value\":{value}}}"
            )?;
        }
        self.swiglu(output)?;
        self.attention(output)
    }

    /// Times the residual SwiGLU classifier over generated weights.
    fn swiglu(&self, output: &mut dyn Write) -> Result<()> {
        let Self { iterations } = *self;
        let projection = NN_WIDTH * NN_HIDDEN;
        let weights: Vec<f32> = (ZERO..projection * SWIGLU_PROJECTIONS
            + NN_WIDTH * NN_CLASSES)
            .map(|index| level(index % NN_CLASSES) * NN_SCALE - NN_SCALE)
            .collect();
        let input: [f32; NN_WIDTH] =
            core::array::from_fn(|index| level(index) * NN_SCALE);
        let (gate, rest) = weights.split_at(projection);
        let (up, rest) = rest.split_at(projection);
        let (down, head) = rest.split_at(projection);
        let layer = SwiGlu::<NN_WIDTH, NN_HIDDEN> {
            gate: Tensor::new(gate, &[NN_WIDTH, NN_HIDDEN])
                .ok_or(ErrorKind::InvalidData)?,
            up: Tensor::new(up, &[NN_WIDTH, NN_HIDDEN])
                .ok_or(ErrorKind::InvalidData)?,
            down: Tensor::new(down, &[NN_HIDDEN, NN_WIDTH])
                .ok_or(ErrorKind::InvalidData)?,
        };
        let infer = || {
            classify::<NN_WIDTH, NN_HIDDEN, NN_CLASSES, TILE_EDGE>(
                black_box(&layer),
                black_box(head),
                black_box(&input),
                |value| silu(value, elementary::exp),
            )
        };
        let elapsed_nanoseconds = time(iterations, || {
            black_box(infer());
        });
        let logits = infer().ok_or(ErrorKind::InvalidData)?;
        let class = argmax(&logits).ok_or(ErrorKind::InvalidData)?;
        ::wasm_direct_core::tracing::info!(
            iterations,
            elapsed_nanoseconds,
            class,
            ?logits,
            "SwiGLU classifier measured"
        );
        writeln!(
            output,
            "{{\"measurement\":\"{SWIGLU}\",\"iterations\":{iterations},\
             \"elapsed_nanoseconds\":{elapsed_nanoseconds},\"class\":{class},\
             \"logits\":{logits:?}}}"
        )?;
        Ok(())
    }

    /// Times one cached grouped-query attention decode step.
    fn attention(&self, output: &mut dyn Write) -> Result<()> {
        let Self { iterations } = *self;
        let token = KeyValue::<MATRIX_RANK, BENCH_EDGE> {
            key: [[NN_SCALE; BENCH_EDGE]; MATRIX_RANK],
            value: [[F32_ONE; BENCH_EDGE]; MATRIX_RANK],
        };
        let mut cache = KvCache::new([token; NN_HIDDEN]);
        for _ in ZERO..NN_HIDDEN {
            cache.push(token).ok_or(ErrorKind::InvalidData)?;
        }
        let query = [[NN_SCALE; BENCH_EDGE]; HYPERCUBE_RANK];
        let attend = || {
            cache.attend(
                black_box(&query),
                black_box(NN_SCALE),
                elementary::exp,
            )
        };
        let elapsed_nanoseconds = time(iterations, || {
            black_box(attend());
        });
        let attended = attend().ok_or(ErrorKind::InvalidData)?;
        let sum: f32 = attended.iter().flatten().fold(F32_ZERO, |a, b| a + b);
        ::wasm_direct_core::tracing::info!(
            iterations,
            elapsed_nanoseconds,
            sum,
            "cached attention measured"
        );
        writeln!(
            output,
            "{{\"measurement\":\"{ATTENTION}\",\"iterations\":{iterations},\
             \"elapsed_nanoseconds\":{elapsed_nanoseconds},\"sum\":{sum}}}"
        )?;
        Ok(())
    }
}
