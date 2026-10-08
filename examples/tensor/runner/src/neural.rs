//! Builtin-backed residual SwiGLU benchmark with optional text weights.
#![no_std]
#![cfg_attr(test, feature(core_intrinsics))]
#![cfg_attr(
    test,
    expect(internal_features, reason = "independent test exponential")
)]

extern crate alloc;
pub use wasm_direct_core::math;

use alloc::vec::Vec;
use core::hint::black_box;
use math::neural::{SwiGlu, classify};
use math::{consts::*, tensor::Tensor};
use wasm_direct_core::{builtins::clock, fs, path::Path};

#[cfg(test)]
fn silu(x: f32) -> f32 {
    math::neural::silu(x, |x| core::intrinsics::expf32(x))
}

async fn read(path: &Path) -> Result<Vec<f32>, &'static str> {
    let values: Vec<f32> = fs::read_to_string(path)
        .await
        .map_err(|_| "input read failed")?
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|_| "invalid input number")?;
    if values.iter().any(|x| !x.is_finite()) {
        return Err("non-finite input".into());
    }
    Ok(values)
}

/// `None` selects the deterministic fixture; paths select caller-supplied
/// weights.
pub async fn run(
    files: Option<(&Path, &Path)>,
    exp: impl Fn(f32) -> f32 + Copy,
) -> Result<Benchmark, &'static str> {
    let projection = NN_WIDTH * NN_HIDDEN;
    let total = CUBE_RANK * projection + NN_WIDTH * NN_CLASSES;
    let (weights, input) = match files {
        None => (
            (ZERO..total)
                .map(|i| (i % NN_CLASSES) as f32 * NN_SCALE - NN_SCALE)
                .collect(),
            (ZERO..NN_WIDTH).map(|i| i as f32 * NN_SCALE).collect(),
        ),
        Some((weights, input)) => (read(weights).await?, read(input).await?),
    };
    if weights.len() != total {
        return Err("wrong weight count");
    }
    let input: [f32; NN_WIDTH] =
        input.try_into().map_err(|_| "wrong input width")?;
    let (gate, rest) = weights.split_at(projection);
    let (up, rest) = rest.split_at(projection);
    let (down, head) = rest.split_at(projection);
    let layer = SwiGlu::<NN_WIDTH, NN_HIDDEN> {
        gate: Tensor::new(gate, &[NN_WIDTH, NN_HIDDEN]).ok_or("gate shape")?,
        up: Tensor::new(up, &[NN_WIDTH, NN_HIDDEN]).ok_or("up shape")?,
        down: Tensor::new(down, &[NN_HIDDEN, NN_WIDTH]).ok_or("down shape")?,
    };
    let mut logits = None;
    let start = clock::wall_clock_now().await.map_err(|_| "clock failed")?;
    for _ in ZERO..BENCH_ITERATIONS {
        logits = Some(black_box(
            classify::<NN_WIDTH, NN_HIDDEN, NN_CLASSES, TILE_EDGE>(
                black_box(&layer),
                black_box(head),
                black_box(&input),
                |x| math::neural::silu(x, exp),
            )
            .ok_or("invalid network shape")?,
        ));
    }
    let logits = logits.ok_or("no inference samples")?;
    if logits.iter().any(|value| !value.is_finite()) {
        return Err("non-finite logits".into());
    }
    let class = logits
        .iter()
        .enumerate()
        .max_by(|a, b| a.1.total_cmp(b.1))
        .map(|(i, _)| i);
    let end = clock::wall_clock_now().await.map_err(|_| "clock failed")?;
    let elapsed_nanoseconds = end
        .as_nanosecond()
        .checked_sub(start.as_nanosecond())
        .filter(|elapsed| *elapsed >= ZERO as i128)
        .ok_or("clock moved backwards")?;
    #[cfg(feature = "tracing")]
    ::tracing::info!(
        iterations = BENCH_ITERATIONS,
        elapsed_nanoseconds,
        "SwiGLU benchmark completed"
    );
    #[cfg(feature = "tracing-debug")]
    ::tracing::debug!(?logits, ?class, "inference output");
    Ok(Benchmark {
        elapsed_nanoseconds,
        logits,
        class,
    })
}

#[derive(Copy, Clone, Debug)]
pub struct Benchmark {
    pub elapsed_nanoseconds: i128,
    pub logits: [f32; NN_CLASSES],
    pub class: Option<usize>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiled_network_matches_scalar_equations() {
        let gate =
            core::array::from_fn::<_, { NN_WIDTH * NN_HIDDEN }, _>(|i| {
                (i % NN_CLASSES) as f32 * NN_SCALE - NN_SCALE
            });
        let up = gate.map(|x| -x);
        let down = gate.map(|x| x * NN_SCALE);
        let head =
            core::array::from_fn::<_, { NN_WIDTH * NN_CLASSES }, _>(|i| {
                (i % NN_WIDTH) as f32 * NN_SCALE
            });
        let layer = SwiGlu::<NN_WIDTH, NN_HIDDEN> {
            gate: Tensor::new(gate.as_slice(), &[NN_WIDTH, NN_HIDDEN]).unwrap(),
            up: Tensor::new(up.as_slice(), &[NN_WIDTH, NN_HIDDEN]).unwrap(),
            down: Tensor::new(down.as_slice(), &[NN_HIDDEN, NN_WIDTH]).unwrap(),
        };
        let input =
            core::array::from_fn::<_, NN_WIDTH, _>(|i| i as f32 * NN_SCALE);
        let mut activation = [F32_ZERO; NN_HIDDEN];
        for h in ZERO..NN_HIDDEN {
            let mut g = F32_ZERO;
            let mut u = F32_ZERO;
            for w in ZERO..NN_WIDTH {
                g += input[w] * gate[w * NN_HIDDEN + h];
                u += input[w] * up[w * NN_HIDDEN + h];
            }
            activation[h] = silu(g) * u;
        }
        let mut expected = [F32_ZERO; NN_CLASSES];
        for w in ZERO..NN_WIDTH {
            let mut residual = input[w];
            for h in ZERO..NN_HIDDEN {
                residual += activation[h] * down[h * NN_WIDTH + w];
            }
            for c in ZERO..NN_CLASSES {
                expected[c] += residual * head[w * NN_CLASSES + c];
            }
        }
        for actual in [
            classify::<NN_WIDTH, NN_HIDDEN, NN_CLASSES, ONE>(
                &layer, &head, &input, silu,
            )
            .unwrap(),
            classify::<NN_WIDTH, NN_HIDDEN, NN_CLASSES, TILE_EDGE>(
                &layer, &head, &input, silu,
            )
            .unwrap(),
        ] {
            for (actual, expected) in actual.into_iter().zip(expected) {
                assert!((actual - expected).abs() <= NN_TOLERANCE);
            }
        }
        assert!(
            classify::<NN_WIDTH, NN_HIDDEN, NN_CLASSES, ZERO>(
                &layer, &head, &input, silu
            )
            .is_none()
        );
    }
}
