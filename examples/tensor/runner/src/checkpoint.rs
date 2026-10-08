//! Checkpoint import and the Qwen3-0.6B decoder layer command.

use std::{
    collections::BTreeMap,
    hint::black_box,
    io::Write,
    path::{Path, PathBuf},
    time::Instant,
};

use clap::Args;
use dynmodel::{
    consts::{
        EXAMPLE_RANK_CAPACITY, EXAMPLE_TENSOR_CAPACITY, GGUF_MAGIC,
        MODEL_NAME_BYTES, QWEN_RMS_EPSILON, QWEN_ROPE_BASE, QWEN_SMALL_HEAD,
        QWEN_SMALL_HIDDEN, QWEN_SMALL_KEYS, QWEN_SMALL_LAYERS,
        QWEN_SMALL_QUERIES, QWEN_SMALL_WIDTH,
    },
    gguf::Gguf,
    index::Index,
    onnx::Onnx,
    payload::Payload,
    qwen3,
    safetensors::Safetensors,
};
use wasm_direct_core::{
    error::{ErrorKind, bail},
    math::{
        attention::{KeyValue, KvCache},
        consts::{
            BENCH_ITERATIONS, F32_ZERO, MATRIX_RANK, NN_CLASSES, NN_HIDDEN,
            NN_WIDTH, ONE, QUANT_BLOCK_ELEMENTS,
        },
        elementary::Portable,
        feedforward::SwiGlu,
        neural::silu,
        sampling::argmax,
        weights::Dtype,
    },
    result::Result,
};
use wasm_direct_example_tensor_guest::{consts::WEIGHTS, elementary};

use crate::{
    bench::{level, time},
    consts::{
        DEFAULT_LAYER, DEFAULT_MODEL_DIRECTORY, IMPORT, LAYER_INPUT_PERIOD,
        ONNX_EXTENSION, SAFETENSORS_EXTENSION, SWIGLU_DOWN, SWIGLU_GATE,
        SWIGLU_HEAD, SWIGLU_UP,
    },
};

/// The Qwen3-0.6B model directory every model command reads.
#[derive(Clone, Debug, Args)]
pub struct Model {
    /// Directory holding the weights, vocabulary, merges and Unicode
    /// categories.
    #[arg(
        long = "model-dir",
        env = "AI_INFERENCE_MODEL_DIR",
        default_value = DEFAULT_MODEL_DIRECTORY
    )]
    pub directory: PathBuf,
}

/// One checkpoint format the import reads.
enum Checkpoint<'a> {
    /// A GGUF file, its descriptor table on the heap.
    Gguf(Box<Gguf<'a, EXAMPLE_TENSOR_CAPACITY, EXAMPLE_RANK_CAPACITY>>),
    /// An indexed Safetensors file, its index on the heap.
    Safetensors(Box<Index<'a, EXAMPLE_TENSOR_CAPACITY, EXAMPLE_RANK_CAPACITY>>),
    /// An ONNX graph and the external data files its initializers name.
    Onnx(Onnx<'a>, &'a BTreeMap<String, Vec<u8>>),
}

impl<'a> Checkpoint<'a> {
    /// Answers the `[output, input]` matrix `name`.
    fn matrix<const INPUT: usize, const OUTPUT: usize>(
        &self,
        name: &str,
    ) -> Result<Payload<'a, MATRIX_RANK, Dtype>> {
        let payload = match self {
            Self::Gguf(model) => model.tensor(name),
            Self::Safetensors(model) => model.tensor(name),
            Self::Onnx(model, external) => model
                .tensor_with(name, |location| {
                    external.get(location).map(Vec::as_slice)
                }),
        };
        match payload {
            Some(payload) if payload.dimensions() == &[OUTPUT, INPUT] => {
                Ok(payload)
            }
            _ => bail!(
                InvalidData,
                "the checkpoint holds {name} as a [{OUTPUT},{INPUT}] matrix"
            ),
        }
    }
}

/// Answers one `LOCATION=PATH` external data mapping.
fn external(text: &str) -> std::result::Result<(String, PathBuf), String> {
    text.split_once('=')
        .filter(|(location, _)| !location.is_empty())
        .map(|(location, path)| (location.to_owned(), PathBuf::from(path)))
        .ok_or_else(|| format!("{text} takes the form LOCATION=PATH"))
}

/// Reads whitespace-separated finite floats.
fn floats(path: &Path) -> Result<Vec<f32>> {
    let values = std::fs::read_to_string(path)?
        .split_whitespace()
        .map(str::parse)
        .collect::<std::result::Result<Vec<f32>, _>>()
        .map_err(|_| ErrorKind::InvalidData)?;
    if values.iter().all(|value| value.is_finite()) {
        Ok(values)
    } else {
        bail!(InvalidData, "the input holds finite floats")
    }
}

/// Options of the checkpoint import.
#[derive(Clone, Debug, Args)]
pub struct Import {
    /// Checkpoint holding the `gate`, `up`, `down` and `head` weights:
    /// `.safetensors`, `.onnx`, or GGUF by its magic bytes.
    checkpoint: PathBuf,
    /// Whitespace-separated input floats, one per model input.
    features: PathBuf,
    /// External ONNX data as `LOCATION=PATH`, one flag per file.
    #[arg(long, value_parser = external)]
    external: Vec<(String, PathBuf)>,
    /// Repetitions of the timed classification.
    #[arg(long, default_value_t = BENCH_ITERATIONS)]
    iterations: usize,
}

impl Import {
    /// Times the imported SwiGLU classifier and writes its logits.
    pub fn run(&self, output: &mut dyn Write) -> Result<()> {
        let bytes = std::fs::read(&self.checkpoint)?;
        let mut files = BTreeMap::new();
        for (location, path) in &self.external {
            files.insert(location.clone(), std::fs::read(path)?);
        }
        let extension = self.checkpoint.extension();
        let model = if extension.is_some_and(|ext| ext == ONNX_EXTENSION) {
            Checkpoint::Onnx(
                Onnx::new(&bytes).ok_or(ErrorKind::InvalidData)?,
                &files,
            )
        } else if bytes.starts_with(GGUF_MAGIC) {
            Checkpoint::Gguf(Box::new(
                Gguf::new(&bytes).ok_or(ErrorKind::InvalidData)?,
            ))
        } else if extension.is_some_and(|ext| ext == SAFETENSORS_EXTENSION) {
            Checkpoint::Safetensors(Box::new(
                Safetensors::new(&bytes)
                    .and_then(|file| file.index())
                    .ok_or(ErrorKind::InvalidData)?,
            ))
        } else {
            bail!(
                InvalidInput,
                "the checkpoint is a .safetensors, .onnx or GGUF file"
            )
        };
        let gate = model.matrix::<NN_WIDTH, NN_HIDDEN>(SWIGLU_GATE)?;
        let up = model.matrix::<NN_WIDTH, NN_HIDDEN>(SWIGLU_UP)?;
        let down = model.matrix::<NN_HIDDEN, NN_WIDTH>(SWIGLU_DOWN)?;
        let head = model.matrix::<NN_WIDTH, NN_CLASSES>(SWIGLU_HEAD)?;
        let layer = SwiGlu::<NN_WIDTH, NN_HIDDEN, _, _, _>::new(
            gate.weights(),
            up.weights(),
            down.weights(),
        )
        .ok_or(ErrorKind::InvalidData)?;
        let input: [f32; NN_WIDTH] = floats(&self.features)?
            .try_into()
            .map_err(|_| ErrorKind::InvalidData)?;
        let classify = || {
            black_box(&layer).classify::<NN_CLASSES, QUANT_BLOCK_ELEMENTS, _>(
                black_box(head.weights()),
                black_box(&input),
                |value| silu(value, elementary::exp),
            )
        };
        let iterations = self.iterations;
        let elapsed_nanoseconds = time(iterations, || {
            black_box(classify());
        });
        let logits = classify().ok_or(ErrorKind::InvalidData)?;
        let class = argmax(&logits).ok_or(ErrorKind::InvalidData)?;
        ::wasm_direct_core::tracing::info!(
            iterations,
            elapsed_nanoseconds,
            class,
            "imported SwiGLU classifier measured"
        );
        writeln!(
            output,
            "{{\"measurement\":\"{IMPORT}\",\"iterations\":{iterations},\
             \"elapsed_nanoseconds\":{elapsed_nanoseconds},\"class\":{class},\
             \"logits\":{logits:?}}}"
        )?;
        Ok(())
    }
}

/// Options of the layer command.
#[derive(Clone, Debug, Args)]
pub struct Layer {
    #[command(flatten)]
    model: Model,
    /// Decoder layer to run.
    #[arg(long, default_value_t = DEFAULT_LAYER)]
    index: usize,
}

impl Layer {
    /// Runs one pretrained layer on a generated input and writes its output
    /// floats.
    pub fn run(&self, output: &mut dyn Write) -> Result<()> {
        let index = self.index;
        if index >= QWEN_SMALL_LAYERS {
            bail!(InvalidInput, "Qwen3-0.6B holds {QWEN_SMALL_LAYERS} layers")
        }
        let bytes = std::fs::read(self.model.directory.join(WEIGHTS))?;
        let mut source = Safetensors::new(&bytes)
            .and_then(|file| {
                file.index::<EXAMPLE_TENSOR_CAPACITY, MATRIX_RANK>()
            })
            .ok_or(ErrorKind::InvalidData)?;
        let layer = qwen3::layer::<
            QWEN_SMALL_WIDTH,
            QWEN_SMALL_HIDDEN,
            QWEN_SMALL_QUERIES,
            QWEN_SMALL_KEYS,
            QWEN_SMALL_HEAD,
            MODEL_NAME_BYTES,
            _,
        >(&mut source, index)
        .ok_or(ErrorKind::InvalidData)?;
        let input: [f32; QWEN_SMALL_WIDTH] = core::array::from_fn(|column| {
            level(column % LAYER_INPUT_PERIOD) / level(QWEN_SMALL_WIDTH)
        });
        let empty = KeyValue {
            key: [[F32_ZERO; QWEN_SMALL_HEAD]; QWEN_SMALL_KEYS],
            value: [[F32_ZERO; QWEN_SMALL_HEAD]; QWEN_SMALL_KEYS],
        };
        let mut cache = KvCache::new([empty; ONE]);
        let mut values = [F32_ZERO; QWEN_SMALL_WIDTH];
        let start = Instant::now();
        layer
            .block()
            .and_then(|block| {
                block.forward::<QUANT_BLOCK_ELEMENTS, _, _>(
                    &input,
                    &mut cache,
                    &mut values,
                    QWEN_RMS_EPSILON,
                    QWEN_ROPE_BASE,
                    &mut Portable,
                )
            })
            .ok_or(ErrorKind::InvalidData)?;
        let elapsed_nanoseconds = start.elapsed().as_nanos();
        ::wasm_direct_core::tracing::info!(
            index,
            elapsed_nanoseconds,
            "Qwen3 pretrained layer ran"
        );
        for value in values {
            output.write_all(&value.to_le_bytes())?;
        }
        Ok(())
    }
}
