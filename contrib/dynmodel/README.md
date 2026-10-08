# dynmodel

`dynmodel` imports checkpoint bytes and exposes checked tensor payloads.
Numeric decoding and inference live in `wasm_direct_core::math`.
The library is `no_std`, works in caller-owned storage and leaves file access
to its caller. The optional `tracing` and `tracing-debug` features report
index checks and payload decoding.

## Payloads and sources

`Payload<RANK, E>` checks shape, scalar count and encoded byte length.
`Source<'a>` resolves named payloads whose lifetime follows the checkpoint
bytes. The associated encoding type covers static formats and runtime `Dtype`
selection.

Safetensors indexes, GGUF and inline ONNX implement `Source`.
`ExternalOnnx` takes a caller-provided reader for external files.
Library parsers borrow input bytes; paths and I/O belong to the application.

## Safetensors

`Safetensors::new(bytes)` checks framing. `index::<TENSORS, RANK>()` checks
descriptors, shapes, offsets, complete payload coverage, duplicate names and
string metadata; `index.tensor::<RANK>(name)` then looks a tensor up.

The scalar formats are F32, F16 and BF16. Tensor count and maximum rank have
const bounds. JSON strings carry escapes and surrogate pairs. The index
accepts exactly these dtypes and the standard descriptor fields.

See the [Safetensors format](https://github.com/safetensors/safetensors#format).

## ONNX initializers

`Onnx::new(bytes)` locates a model graph through bounded protobuf traversal.
`tensor::<RANK>(name)` reads dense F32/F16/BF16 `raw_data` initializers.
This API imports weights; the operator graph stays with ONNX runtimes.

### ONNX external data

`tensor_with(name, reader)` maps relative locations to borrowed file bytes.
It checks offsets, lengths, tensor cardinality, path traversal and duplicate
metadata. Several tensors share separate ranges of one file. Location,
offset and length are the metadata keys it reads.

See the [ONNX schema](https://github.com/onnx/onnx/blob/main/onnx/onnx.proto)
and [external-data format](https://onnx.ai/onnx/repo-docs/ExternalData.html).

## GGUF checkpoints

`Gguf<TENSORS, RANK, METADATA, DEPTH>` reads little-endian GGUF v3.
Tensor count, rank, metadata count and array nesting have independent const
bounds. Metadata arrays are traversed iteratively.

The encodings are F32, F16, BF16, Q4_0 and Q8_0. Quantized input carries
quantization version 2 and rows divisible by 32. GGML dimensions are reversed
into conventional row-major shapes. The parser checks alignment, overlap,
bounds, names and metadata framing, and accepts gaps between tensors and
trailing bytes.

Files are little-endian and carry the encodings above. Loading a GGUF
checkpoint reads its tensors; the model architecture comes from the caller.

See the [GGUF format](https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md).

### Quantized blocks

`math::quantized::{Q4_0, Q8_0}` implements `Encoding`.
`Weights` counts and addresses scalar elements while storing encoded blocks.
`decode_into` and `decode_range` write into caller-provided output storage.
Every byte read is explicitly little-endian.

## Encoded inference

`math::linear::project<INPUT, OUTPUT, BLOCK, E>` reads an output-major encoded
matrix, an optional bias and a const decoding workspace, and keeps the matrix
encoded. `project_dynamic` takes runtime dimensions.

`Embedding` provides row lookup and tied output projection.
`feedforward::SwiGlu` borrows independently encoded gate, up and down weights.
`decoder::Attention` combines projections, optional head norms, RoPE and
grouped-query cached attention. `block::Block` adds normalization,
feed-forward computation and residual connections.

`layer::Layer::new(source, names)` resolves a decoder layer's matrices and
norm vectors. Norms are decoded once; matrices stay borrowed and encoded.
`Layer::block()` exposes the mathematical block.

### Hugging Face Qwen3 layer mapping

`qwen3::layer` maps layer-local names to the Qwen3 checkpoint layout.
Model geometry and name-buffer capacity are const parameters.
`SmallLayer<E>` selects Qwen3-0.6B geometry.

See [Qwen3 inference, generation and tokenization](../../examples/tensor/QWEN3.md).

## Tokenization

- `token::ByteLevel`: reversible byte alphabet. Decoded pieces concatenate
  before UTF-8 decoding because a token may end within a character.
- `vocabulary::Vocabulary`: borrowed JSON vocabulary with optional indexed
  lookup and caller-owned slots.
- `merges::Merges`: merge priorities, optionally indexed for binary search.
- `bpe::merge`: merging within one pre-tokenized piece.
- `pretoken::Pieces`: Qwen text segmentation with a caller-supplied Unicode
  classifier.
- `unicode::Categories`: general-category index from a supplied Unicode data
  file. The caller selects the version matching the tokenizer.
- `chat::Qwen3` and `encode::Encoder`: chat-template fragments with explicit
  special tokens, encoded incrementally.

## Builtin-backed examples

The `tensor-import` task reads checkpoints through core filesystem builtins.
It reads `gate.weight`, `up.weight`, `down.weight` and `head.weight`
in output-major shapes `[32,16]`, `[32,16]`, `[16,32]` and `[4,16]`.
Its input holds 16 whitespace-separated floats.

```sh
cargo build -p wasm-direct-example-tensor --bin wasm-direct-example-tensor --profile nostd \
  --features example-runtime --target x86_64-unknown-linux-gnu \
  -Zbuild-std=core,alloc --offline
target/x86_64-unknown-linux-gnu/nostd/wasm-direct-example-tensor \
  "$CHECKPOINT" "$INPUT"
```

`CHECKPOINT` and `INPUT` name the input paths. External ONNX data takes
appended `LOCATION=PATH` mappings. The host detects GGUF by its magic bytes and
runs this example architecture.

The host reports success or failure through its exit status. Measurements
read the core wall-clock builtins and keep forward movement alone. Default
execution is silent.

## PolyASM guest library

`tensor-model-guest` loads a matrix named `weight` with shape `[4,16]`
from Safetensors or float GGUF and projects a 16-element input into four
outputs. It works in a bounded decoding workspace with zero host services.
Its compiler-selected `polyasm_entry` documents its register and aliasing
rules; the tensor runner `project` command enters that record with the buffers
placed in guest memory.

`POLYASM_TOOLCHAIN` names a Rust toolchain providing the PolyASM target, and
`GUEST_BUILD` an isolated Cargo output directory.

```sh
rustup run "$POLYASM_TOOLCHAIN" cargo build -p dynmodel --lib \
  --profile nostd --no-default-features --target polyasm32-unknown-unknown \
  --target polyasm64-unknown-unknown --target-dir "$GUEST_BUILD" --offline
rustup run "$POLYASM_TOOLCHAIN" cargo build -p wasm-direct-example-tensor-guest \
  --example tensor-model-guest --profile nostd --features model \
  --target polyasm64-unknown-unknown --target-dir "$GUEST_BUILD" --offline
```

Each compiler build takes its own output directory. See
[tensor execution procedures](../../examples/tensor/README.md) for Polytime,
CPU, RTL and GPU examples.
