# dynmodel

`dynmodel` imports checkpoint bytes and exposes checked tensor payloads.
Numeric decoding and inference live in `wasm_direct_core::math`.
The library is `no_std`, uses caller-owned storage and performs no filesystem
access. Optional `tracing` and `tracing-debug` features are disabled by default.

## Payloads and sources

`Payload<RANK, E>` validates shape, scalar count and encoded byte length.
`Source<'a>` resolves named payloads whose lifetime follows the checkpoint
bytes. The associated encoding type supports static formats and runtime
`Dtype` selection.

Safetensors indexes, GGUF and inline ONNX implement `Source`.
`ExternalOnnx` accepts a caller-provided reader for external files.
Library parsers borrow input bytes; paths and I/O are application concerns.

## Safetensors

`Safetensors::new(bytes)` checks framing. Call
`index::<TENSORS, RANK>()` to validate descriptors, shapes, offsets, complete
payload coverage, duplicate names and string metadata before looking up
`index.tensor::<RANK>(name)`.

Supported scalar formats are F32, F16 and BF16. Tensor count and maximum rank
have const bounds. JSON strings support escapes and surrogate pairs.
Unsupported dtypes and descriptor fields are rejected.

See the [Safetensors format](https://github.com/safetensors/safetensors#format).

## ONNX initializers

`Onnx::new(bytes)` locates a model graph using bounded protobuf traversal.
`tensor::<RANK>(name)` reads dense F32/F16/BF16 `raw_data` initializers.
This API imports weights; it does not execute an ONNX operator graph.
Sparse initializers and typed repeated data are unsupported.

### ONNX external data

`tensor_with(name, reader)` maps relative locations to borrowed file bytes.
It checks offsets, lengths, tensor cardinality, path traversal and duplicate
metadata. Multiple tensors may reference separate ranges of one file.
Checksum metadata is unsupported.

See the [ONNX schema](https://github.com/onnx/onnx/blob/main/onnx/onnx.proto)
and [external-data format](https://onnx.ai/onnx/repo-docs/ExternalData.html).

## GGUF checkpoints

`Gguf<TENSORS, RANK, METADATA, DEPTH>` reads little-endian GGUF v3.
Tensor count, rank, metadata count and array nesting have independent const
bounds. Metadata arrays are traversed without recursion.

Supported encodings are F32, F16, BF16, Q4_0 and Q8_0. Quantized input requires
quantization version 2 and rows divisible by 32. GGML dimensions are reversed
into conventional row-major shapes. The parser checks alignment, overlap,
bounds, names and metadata framing. Gaps between tensors and trailing bytes
are allowed.

Other quantization types, big-endian files and Ollama model discovery are
unsupported. Loading a GGUF checkpoint does not select or execute its model
architecture.

See the [GGUF format](https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md).

### Quantized blocks

`math::quantized::{Q4_0, Q8_0}` implements `Encoding`.
`Weights` counts and addresses scalar elements while storing encoded blocks.
`decode_into` and `decode_range` use caller-provided output storage.
All byte reads have explicit little-endian semantics.

## Encoded inference

`math::linear::project<INPUT, OUTPUT, BLOCK, E>` uses an output-major encoded
matrix, optional bias and a const decoding workspace. It does not expand the
whole matrix. `project_dynamic` accepts runtime dimensions.

`Embedding` supports row lookup and tied output projection.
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
Full-model execution across every Polytime backend remains incomplete.

## Tokenization

- `token::ByteLevel`: reversible byte alphabet. Concatenate decoded pieces
  before UTF-8 validation because tokens may split a character.
- `vocabulary::Vocabulary`: borrowed JSON vocabulary with optional indexed
  lookup and caller-owned slots.
- `merges::Merges`: merge priorities, optionally indexed for binary search.
- `bpe::merge`: merging within one pre-tokenized piece.
- `pretoken::Pieces`: Qwen text segmentation with a caller-supplied Unicode
  classifier.
- `unicode::Categories`: general-category index from a supplied Unicode data
  file. The caller selects the version matching the tokenizer.

Special-token handling and complete chat-template rendering are separate from
ordinary-text encoding.

## Builtin-backed examples

The `tensor-import` task reads checkpoints through core filesystem builtins.
It expects `gate.weight`, `up.weight`, `down.weight` and `head.weight`
in output-major shapes `[32,16]`, `[32,16]`, `[16,32]` and `[4,16]`.
Its input contains 16 whitespace-separated floats.

```sh
cargo build -p tensor-runner --bin tensor-runner --profile nostd \
  --features example-runtime --target x86_64-unknown-linux-gnu \
  -Zbuild-std=core,alloc --offline
target/x86_64-unknown-linux-gnu/nostd/tensor-runner \
  "$CHECKPOINT" "$INPUT"
```

Set `CHECKPOINT` and `INPUT` to the input paths. For external ONNX data,
append `LOCATION=PATH` mappings. The host detects GGUF by its magic bytes.
It runs this example architecture, not an arbitrary graph from the file.

The host returns success or failure through its exit status. Measurements use
core wall-clock builtins and reject backwards movement. This is not a
monotonic-clock guarantee. Default execution is silent.

## PolyASM guest library

`tensor-model-guest` loads a matrix named `weight` with shape `[4,16]`
from Safetensors or float GGUF and projects a 16-element input into four
outputs. It uses a bounded decoding workspace and no host services.
Its compiler-selected `polyasm_entry` documents its register and aliasing
contract; the tensor runner `project` command enters that record with the
buffers placed in guest memory.

Set `POLYASM_TOOLCHAIN` to a Rust toolchain providing the PolyASM target,
and `GUEST_BUILD` to an isolated Cargo output directory.

```sh
rustup run "$POLYASM_TOOLCHAIN" cargo build -p dynmodel --lib \
  --profile nostd --no-default-features --target polyasm32-unknown-unknown \
  --target polyasm64-unknown-unknown --target-dir "$GUEST_BUILD" --offline
rustup run "$POLYASM_TOOLCHAIN" cargo build -p tensor-guest \
  --example tensor-model-guest --profile nostd --features model \
  --target polyasm64-unknown-unknown --target-dir "$GUEST_BUILD" --offline
```

Use a separate output directory for each compiler build.

## Validation

```sh
cargo check -p dynmodel --offline
cargo test -p dynmodel --offline
cargo test -p tensor-guest --example tensor-model-guest \
  --features model --offline
```

Tests cover format framing, malformed inputs, encoded projection and numerical
reference comparisons. See [tensor execution procedures](../../examples/tensor/README.md)
for Polytime, CPU, RTL and GPU examples. Compilation, simulation and physical
device execution are distinct validation scopes.
