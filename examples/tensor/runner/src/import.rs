//! Builtin-backed, no_std checkpoint inference task.
#![no_std]

extern crate alloc;

use alloc::{collections::BTreeMap, string::String, vec::Vec};
use core::hint::black_box;
use dynmodel::{
    consts::*, gguf::Gguf, index::Index, onnx::Onnx, payload::Payload,
    safetensors::Safetensors,
};
use wasm_direct_core::math::{
    consts::*, feedforward::SwiGlu, neural::silu, weights::Dtype,
};
use wasm_direct_core::{builtins::clock, fs, path::Path};

enum Model<'a> {
    Gguf(Gguf<'a, EXAMPLE_TENSOR_CAPACITY, EXAMPLE_RANK_CAPACITY>),
    Safetensors(Index<'a, EXAMPLE_TENSOR_CAPACITY, EXAMPLE_RANK_CAPACITY>),
    Onnx(Onnx<'a>, BTreeMap<String, Vec<u8>>),
}
impl<'a> Model<'a> {
    fn tensor<'b, const RANK: usize>(
        &'b self,
        name: &str,
    ) -> Option<Payload<'b, RANK, Dtype>> {
        match self {
            Self::Gguf(model) => model.tensor(name),
            Self::Safetensors(model) => model.tensor(name),
            Self::Onnx(model, external) => {
                let model: Onnx<'b> = *model;
                model.tensor_with(name, |location| {
                    external.get(location).map(Vec::as_slice)
                })
            }
        }
    }
}

fn matrix<'a, const INPUT: usize, const OUTPUT: usize>(
    model: &'a Model<'_>,
    name: &str,
) -> Result<Payload<'a, MATRIX_RANK, Dtype>, &'static str> {
    let payload = model.tensor::<MATRIX_RANK>(name).ok_or("missing matrix")?;
    if payload.dimensions() != &[OUTPUT, INPUT] {
        return Err("unexpected matrix shape");
    }
    Ok(payload)
}

/// Inputs are explicit because this task does not read process-global
/// arguments. The embedding runtime supplies filesystem/clock builtins and
/// exponential math.
pub async fn run(
    checkpoint: &Path,
    features: &Path,
    external: &[(&str, &Path)],
    exp: impl Fn(f32) -> f32 + Copy,
) -> Result<Benchmark, &'static str> {
    let bytes = fs::read(checkpoint)
        .await
        .map_err(|_| "checkpoint read failed")?;
    let model = if checkpoint.ends_with(".safetensors") && external.is_empty() {
        Model::Safetensors(
            Safetensors::new(&bytes)
                .ok_or("invalid Safetensors framing")?
                .index::<EXAMPLE_TENSOR_CAPACITY, EXAMPLE_RANK_CAPACITY>()
                .ok_or("unsupported or invalid tensor header")?,
        )
    } else if bytes.starts_with(GGUF_MAGIC) && external.is_empty() {
        Model::Gguf(
            Gguf::new(&bytes)
                .ok_or("unsupported or invalid GGUF checkpoint")?,
        )
    } else if checkpoint.ends_with(".onnx") {
        let mut files = BTreeMap::new();
        for &(location, path) in external {
            if location.is_empty() || files.contains_key(location) {
                return Err("empty or duplicate external location");
            }
            files.insert(
                String::from(location),
                fs::read(path).await.map_err(|_| "external read failed")?,
            );
        }
        Model::Onnx(Onnx::new(&bytes).ok_or("invalid ONNX framing")?, files)
    } else {
        return Err("expected .safetensors, .onnx or .gguf checkpoint");
    };
    let gate = matrix::<NN_WIDTH, NN_HIDDEN>(&model, "gate.weight")?;
    let up = matrix::<NN_WIDTH, NN_HIDDEN>(&model, "up.weight")?;
    let down = matrix::<NN_HIDDEN, NN_WIDTH>(&model, "down.weight")?;
    let head = matrix::<NN_WIDTH, NN_CLASSES>(&model, "head.weight")?;
    let layer = SwiGlu::<NN_WIDTH, NN_HIDDEN, _, _, _>::new(
        gate.weights(),
        up.weights(),
        down.weights(),
    )
    .ok_or("invalid layer weights")?;
    let input: Vec<f32> = fs::read_to_string(features)
        .await
        .map_err(|_| "input read failed")?
        .split_whitespace()
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|_| "invalid input number")?;
    let input: [f32; NN_WIDTH] =
        input.try_into().map_err(|_| "input width mismatch")?;
    if input.iter().any(|value| !value.is_finite()) {
        return Err("non-finite input".into());
    }
    let start = clock::wall_clock_now().await.map_err(|_| "clock failed")?;
    let mut answer = None;
    for _ in ZERO..BENCH_ITERATIONS {
        answer = black_box(&layer)
            .classify::<NN_CLASSES, QUANT_BLOCK_ELEMENTS, _>(
                black_box(head.weights()),
                black_box(&input),
                |x| silu(x, exp),
            );
        black_box(answer);
    }
    let answer = answer.ok_or("inference failed")?;
    if answer.iter().any(|value| !value.is_finite()) {
        return Err("non-finite output".into());
    }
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
        "imported SwiGLU benchmark completed"
    );
    #[cfg(feature = "tracing-debug")]
    ::tracing::debug!(logits = ?answer, "inference output");
    Ok(Benchmark {
        elapsed_nanoseconds,
        logits: answer,
    })
}

/// Measurements are returned even when logging is disabled.
#[derive(Clone, Copy, Debug)]
pub struct Benchmark {
    pub elapsed_nanoseconds: i128,
    pub logits: [f32; NN_CLASSES],
}
