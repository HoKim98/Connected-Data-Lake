# dynmodel

Model checkpoint import lives here; numeric decoding and inference live in
`wasm_direct_core::math`. The crate is always `no_std`. The default build adds no external library
dependency. Optional `tracing` logging uses the workspace tracing dependency
with its default features disabled; `tracing-debug` enables tensor-level details.
Both features are disabled by default. There is no `std` feature.

Current implementation:

* `Payload<RANK, E>` checks scalar count against shape and encoded byte length,
  then decodes into caller-owned storage as a checked tensor view.
* `Safetensors` reads the little-endian length prefix and borrows the UTF-8 header.
  `index::<TENSORS, RANK>()` validates F32/F16/BF16 descriptors, shapes, offsets,
  complete data coverage, duplicate names and string-only metadata. It supports
  JSON escapes (including surrogate pairs), empty tensors and scalar rank zero.
  Both tensor count and maximum rank are const bounds; metadata key count shares
  the tensor-count bound. `index.tensor::<RANK>(name)` resolves named payloads.
* Static `Float32`, `Float16`, `BFloat16` and runtime `Dtype` decoding are in
  `math::weights`. They use explicit little-endian reads, including unaligned
  payloads, without pointer casts or allocation.

`Safetensors::new` checks only framing; use `index` before trusting header
metadata. Unsupported dtypes and unknown descriptor fields are rejected.
ONNX typed data and further GGUF encodings remain open. This is not an inference server API.

The `tensor-import` example accepts Safetensors, ONNX and GGUF checkpoints and loads `gate.weight`, `up.weight`, `down.weight` and
`head.weight` from a checkpoint into the residual SwiGLU classifier. Shapes are
`[32,16]`, `[32,16]`, `[16,32]`, `[4,16]` respectively: conventional exported
`[output,input]` layout. The encoded feed-forward kernel consumes this output-major layout directly. `INPUT.txt` contains 16 whitespace-separated floats.

The example is a `no_std` library task, built with:

```sh
cargo build -p dynmodel --example tensor-import --features example-builtins --offline
```

Call `run(checkpoint, input, external, exp).await` from an embedding runtime
that provides the core filesystem and clock builtins. Paths use
`wasm_direct_core::path::Path`; `external` is a slice of `(location, path)`
pairs. The exponential callback supplies the target's math implementation.
The task returns elapsed nanoseconds and logits; it does not read process
arguments or write to stdout. Elapsed time uses the available wall clock and
rejects backwards movement. It is not a monotonic-clock guarantee.
`example-builtins` enables only allocation, filesystem and clock capabilities.
The `tensor-host` Linux runner has executed the converted task with the nonzero
Safetensors, inline ONNX and external ONNX fixtures. Build and run it without
linking `std`:

```sh
cargo build -p dynmodel --example tensor-host --profile nostd --features example-runtime \
  --target x86_64-unknown-linux-gnu -Zbuild-std=core,alloc --offline
target/x86_64-unknown-linux-gnu/nostd/examples/tensor-host MODEL.safetensors INPUT.txt
```

`-Zbuild-std=core,alloc` rebuilds only those two crates with aborting panic
behavior; the prebuilt allocator otherwise retains unwind-library references.
The runner uses the core Linux allocator and blocking eDMA. It returns success
or failure via exit status and has no default output. Without arguments it runs
the tensor, SwiGLU and cached-attention fixtures. ONNX external arguments use
`LOCATION=PATH` after the input path. Execution is verified on Linux x86-64;
other architecture runners remain part of the outstanding work.

The loader’s nonzero fixture has been executed and compared with an independent
scalar network calculation. It is not a pretrained language-model test.

The [Safetensors specification](https://github.com/safetensors/safetensors#format)
defines the header and offset convention used here.

```sh
cargo check -p dynmodel --offline
cargo test -p dynmodel --offline
```


## ONNX initializers

`Onnx::new(bytes)` locates the ModelProto graph using a bounded protobuf wire
reader. `tensor::<RANK>(name)` imports a named dense `raw_data` initializer as
F32/F16/BF16 and validates exact shape/cardinality. Packed and unpacked dimension
fields are supported; duplicate matching names and singular fields are rejected.
The [ONNX tensor schema](https://github.com/onnx/onnx/blob/main/onnx/onnx.proto)
defines the field numbers and little-endian raw representation.

Pass the `.onnx` checkpoint path to the same async `run` task.

This imports weights into the Rust example model; it does not execute or
validate the ONNX operator graph. Sparse initializers and typed repeated data are currently rejected. Semantic validation applies to the selected
initializer, while protobuf framing is checked across the traversed messages.
The same nonzero SwiGLU fixture imported from ONNX and Safetensors produced
identical logits. Malformed/truncated wire data, duplicate fields and unsupported
storage modes have dedicated rejection tests.


### ONNX external data

`Onnx::tensor_with(name, reader)` also accepts external data. The callback maps
an ONNX relative location to borrowed complete-file bytes; dynmodel checks
optional decimal offsets and lengths, defaults missing offsets to zero and
missing lengths to the remaining file, then checks exact tensor cardinality.
It performs no filesystem access. Duplicate metadata, path traversal, invalid
ranges and raw/external mixtures are rejected. Checksum metadata remains
unsupported and is rejected rather than reported as verified.

The example accepts explicit `(location, path)` pairs, such as
`("checkpoint.bin", external_path)`, in its `external` argument.

Multiple tensors may share one mapped file at distinct offsets. An external
version of the nonzero SwiGLU fixture produced the same logits as its inline
ONNX and Safetensors versions. See the
[ONNX external-data specification](https://onnx.ai/onnx/repo-docs/ExternalData.html)
for the location, offset and length convention.


## PolyASM guest library

The default library API borrows caller-provided checkpoint bytes and performs
no allocation, filesystem calls or runtime initialization. Host capabilities
are restricted to the opt-in example features.

The default dynmodel library and `tensor-model-guest` have been built through
Cranelift for `polyasm-unknown-unknown`, `polyasm32-unknown-unknown` and
`polyasm64-unknown-unknown`. The example is also built for Wasm. It loads a
Safetensors or unquantized GGUF matrix named `weight` with shape `[4,16]`, decodes through a fixed 32-scalar buffer, and projects a caller-provided 16-element input into four outputs.
The safe `project` API borrows slices/arrays; the exported memory entrypoint
has an explicit pointer-lifetime and aliasing contract. PolyASM selects the
crate-root `polyasm_entry` function. No host service is used by this guest.

```sh
cargo +polyasm-tensor build -p dynmodel --lib --profile nostd --no-default-features \
  --target polyasm32-unknown-unknown --target polyasm64-unknown-unknown \
  --target-dir /tmp/dynmodel-polyasm-build --offline
cargo +polyasm-tensor build -p dynmodel --example tensor-model-guest --profile nostd \
  --features example-guest --target polyasm64-unknown-unknown \
  --target-dir /tmp/dynmodel-polyasm-build --offline
cargo test -p dynmodel --example tensor-model-guest --features example-guest --offline
```

The projection test checks exported row ordering, the memory entrypoint and
every truncated checkpoint prefix. These tests run natively. The emitted guest
also passes Polytime projection checks described below. Interpreted execution
does not establish runtime behavior on every hardware architecture.

The workspace's repaired `polyasm-tensor` toolchain is isolated under
`build/x86_64-unknown-linux-gnu/lane-tensor`. The existing `polyasm-stage1` was
preserved. Its host library files existed but their metadata was unreadable by
that compiler. Reassembling stage1 and its host/PolyASM libraries resolved the
sysroot failure. The Cranelift-only bootstrap configuration is recorded in
[`examples/tensor/bootstrap.toml`](../../examples/tensor/bootstrap.toml).
Host linker executables were copied from the existing lane; no LLVM codegen
backend was built by this repair.

Use a fresh Cargo target directory when changing these custom compiler builds:
their version strings can coincide, and reusing older compiler artifacts caused
invalid field metadata and compiler failures during the first check. The
successful guest builds use the isolated directory shown above.


## GGUF checkpoints

`Gguf<TENSORS, RANK, METADATA, DEPTH>` borrows GGUF v3 little-endian bytes and
returns the same named `Payload` API. Tensor/metadata counts, maximum rank and
nested metadata-array depth have independent const bounds. Arrays are traversed
iteratively, without recursion or allocation. Supported weights are F32, F16
and BF16, plus Q4_0 and Q8_0 with quantization version 2. Quantized rows
must contain a multiple of 32 elements. GGML dimension order is reversed into conventional row-major shapes.

The loader validates descriptor names, duplicate keys, metadata value framing,
boolean values, shape products, aligned data starts, disjoint tensor ranges and
file bounds. Alignment defaults to 32 and accepts nonzero multiples of eight,
including 24. Header padding must be zero. Inter-tensor gaps and trailing bytes
are allowed; this loader does not claim complete file-byte coverage.
See the [GGUF specification](https://raw.githubusercontent.com/ggml-org/ggml/master/docs/gguf.md).

The builtin-backed importer recognizes GGUF magic bytes, including blobs without
an extension, and feeds its named matrices into the same SwiGLU example.
A nonzero GGUF conversion of the existing fixture completed through `tensor-host`
without `std`. The projection guest also accepts GGUF and builds for all three
PolyASM targets. Native tests verify projection, mixed dtypes, axis order,
truncation, overlap, overflow, duplicate names/keys, nested arrays and alignment.

Other quantized GGUF types (including K-quants), big-endian files, Ollama model discovery/download and
pretrained LLM integration remain unsupported. Loading a GGUF fixture is
not evidence of full Ollama model execution.


### Quantized blocks

`math::quantized::{Q4_0, Q8_0}` implements the same `Encoding` trait as float
weights. `Encoding::BYTES` and `ELEMENTS` describe bytes and scalar elements per
block; runtime `Dtype` provides both through methods. `Weights::len` counts
scalars, `get` addresses individual scalars, and `decode_into` decodes complete
blocks into caller-owned storage. Bulk decoding reads the FP16 scale once per
block. No allocation or external decoding library is required.

Q4_0 stores 32 values in 18 bytes; low nibbles precede high nibbles in decoded
order, with a zero point of eight. Q8_0 stores 32 signed bytes and an FP16 scale
in 34 bytes. These layouts follow the
[GGML block decoders](https://raw.githubusercontent.com/ggml-org/ggml/master/src/ggml-quants.c).
Tests cover every packed byte pattern, negative and zero scales, unaligned
multiple blocks, malformed geometry and projection against an independent scalar
calculation. Mixed float/quantized classifier fixtures run through the no_std
Linux host. These fixtures use exactly representable weights; they do not measure
accuracy loss from quantizing a pretrained model.


## Builtin-backed Polytime benchmarks

`example-polytime` extends `tensor-host` with the interpreter and its shared
shaping library. Both backend libraries now default to no_std; command-line
option derives require the separate `clap` feature. The tensor host does not
enable that feature. Its runtime dependency tree contains no clap dependency.

```sh
cargo build -p dynmodel --example tensor-host --profile nostd \
  --features example-polytime --target x86_64-unknown-linux-gnu \
  -Zbuild-std=core,alloc --offline
target/x86_64-unknown-linux-gnu/nostd/examples/tensor-host polytime IMAGE.poly 10
```

An optional final path receives the initial guest memory image through file
builtins. The async `tensor-polytime` library task returns typed measurements;
`tracing` emits them when enabled. The default host checks results and exits
silently. Timing uses wall-clock builtins and rejects clock regressions.
The 32-bit and 64-bit compiler-produced tensor fixtures passed all five kernels
with two seeds each. This validates interpreted execution on the Linux host;
it does not establish execution on every hardware backend.


### Execute checkpoint decoding inside Polytime

The `example-polytime` host also provides a projection check:

```sh
target/x86_64-unknown-linux-gnu/nostd/examples/tensor-host project \
  /tmp/dynmodel-polyasm-build/polyasm32-unknown-unknown/nostd/examples/tensor_model_guest.poly \
  WEIGHTS.safetensors
```

The checkpoint must contain `weight` with shape `[4,16]`. GGUF input is detected
by magic bytes. This command supplies the vector `[1,2,...,16]`, loads the
checkpoint into guest memory, and calls the compiled `tensor_checkpoint_project`
entrypoint. All four outputs must exactly equal the host's scalar row-dot-product
calculation and be finite. The runner supplies separate integer and floating
register files. Guest buffers use checked non-overlapping byte ranges before the
stack, and floating buffers are serialized explicitly in little-endian order.

Safetensors and GGUF fixtures with F32, F16 and BF16 weights passed on each of
`polyasm-unknown-unknown`, `polyasm32-unknown-unknown` and
`polyasm64-unknown-unknown`: 18 complete guest executions, including checkpoint
parsing, numeric decoding and linear projection. This is Polytime interpreted
execution in the no_std Linux host. Hardware execution and full pretrained LLM
integration remain separate outstanding checks.


### Bounded decoding during projection

`math::linear::project<INPUT, OUTPUT, BLOCK, E>` multiplies an output-major
encoded matrix by an input vector, with an optional bias. It keeps only `BLOCK`
decoded f32 values in local storage. It never allocates or expands the complete
weight matrix. Static encodings and runtime `Dtype` share this operation.
`Weights::decode_range` reads a checked scalar range, using bulk decoding for
complete encoding blocks and scalar decoding for boundary fragments.

The checkpoint guest uses `BLOCK = 32`: 128 bytes of decoded-weight workspace,
independent of its matrix dimensions. Const generic input/output dimensions are
retained. Range tests cover every subrange of a three-block Q4_0 tensor, and
projection tests use rows crossing encoding blocks with buffer lengths 1, 7, 32
and 64. The rebuilt PolyASM guests pass all 18 float checkpoint combinations
above using this bounded decoding path. Quantized generic projection is also
checked natively; the fixed exported `[4,16]` guest entry requires float GGUF rows.


### Encoded SwiGLU feed-forward layers

`math::feedforward::SwiGlu<WIDTH, HIDDEN, G, U, D>` borrows checked gate/up/down
weights, with independent encoding types. Its constructor validates scalar
counts. `forward<BLOCK>` reuses caller-owned gate/up/output arrays and applies
the encoded linear kernels. `classify<CLASSES, BLOCK, E>` adds the residual and
an independently encoded head. Activation math remains caller-selected; the
import example uses the existing stable SiLU implementation.

`tensor-import` now retains borrowed encoded payloads for all four matrices.
It no longer allocates decoded matrices or transposed copies. File contents and
external ONNX files still use host-owned byte buffers. Each measured iteration
includes weight decoding as part of inference, so these timings cannot be
compared directly with the former benchmark that decoded every matrix before
timing began.

A mixed F32/BF16/Q8_0 layer and its residual classifier match an independent F64
oracle within 1e-6. The no_std host executes Safetensors, inline/external ONNX,
float GGUF and Q4_0/Q8_0 mixed GGUF fixtures through this path. This feed-forward
layer is reusable decoder math; complete pretrained transformer execution is
still outstanding.


### Embedding lookup and tied output weights

`math::embedding::Embedding<E, S>` borrows a `[tokens, width]` encoded table.
The shape policy defaults to runtime dimensions; `Vocabulary<TOKENS, WIDTH, E>`
selects static dimensions through the same implementation. Construct it from a
rank-two payload's `weights()` and `dimensions()` after resolving the model's
embedding tensor name.

`lookup(token, output)` decodes only the selected row. Invalid IDs and output
lengths return `None` before writing. `project<BLOCK>(input, bias, logits)` uses
the same borrowed table as the output head, allowing tied weights without a
second matrix copy. An untied model can supply a separate encoded linear head.
Static and dynamic projections share the same loop and const decoding workspace;
`linear::project_dynamic` also exposes runtime input/output widths directly.

Q8_0 tests compare every embedding row and all tied-head logits against scalar
references, including rows that occupy only half a quantization block. They
check static shape mismatch, overflow, invalid token IDs, bias lengths and empty
vocabularies. These primitives are preparation for complete LLM decoding;
tokenization and the full pretrained decoder example are still unfinished.

### Composed decoder attention

`math::decoder::Attention<WIDTH, QUERIES, KEYS, HEAD, Q, K, V, O>` borrows
output-major Q/K/V/output projections with independent encodings. Optional Q/K
normalization weights are shared across heads. It composes encoded projection,
head RMS normalization, split-half RoPE, one-token KV append, grouped-query
attention and output projection. `decoder::Math` supplies the four required
transcendental operations without selecting an external math library.

The current token position is the visible cache length. Successful inference
appends exactly one token. An `Option::None` result preserves the caller's output
and previously visible cache prefix; unused backing storage is not erased when
a failed append is rewound. A full cache is rejected before decoding. Missing
Q/K norms disable that normalization. Model width and total projected head width
are independent dimensions, allowing Qwen3-style attention geometry.

The composed path is checked against a separate F64 full-prefix calculation for
three tokens with Q/K normalization and shared KV heads. Additional checks cover
output-projection failure and retry, cache capacity, absent norms and distinct
split-half frequencies. Library builds pass for Wasm and the three PolyASM
triples; these checks do not yet establish execution of a full pretrained decoder.

```sh
rustc --edition 2024 -O --test examples/tensor/decoder.rs -o /tmp/tensor-decoder-tests
/tmp/tensor-decoder-tests
```

### Complete pre-normalized decoder block

`math::block::Block` combines encoded attention and SwiGLU with both RMS
normalizations and residual additions. Model width, hidden width, query/KV head
counts and head width are const parameters. Seven projection encoding types are
independent, and normalization arrays are borrowed. An absent block norm supplies
unit weights to RMS normalization; it does not disable normalization.

`forward<DECODE>` commits one token's output and visible KV state only after the
entire block succeeds. Failure after attention—including a bad second norm or
non-finite feed-forward output—rewinds the new token and leaves caller output
unchanged. Earlier cache contents remain visible and intact; unused backing bytes
are not erased. Activation buffers and the decoding workspace have const sizes,
and weight matrices stay encoded.

The decoder test suite checks two consecutive complete-block outputs against an
independent F64 calculation, including both residual additions. It also checks
late failures and a successful retry. This supplies full decoder-block math;
the complete pretrained stack now runs on token IDs as described below; tokenization remains pending.

### Common sources and named decoder layers

`source::Source<'a>` returns borrowed, const-rank payloads whose lifetime follows
the checkpoint bytes, independently of each lookup borrow. Safetensors `Index`,
`Gguf` and inline `Onnx` implement it. `ExternalOnnx` adds a caller-provided
`FnMut` reader for external ONNX files; path and range checks remain in the ONNX
parser. The interface has an associated encoding type, allowing custom static
sources as well as the built-in runtime `Dtype` sources.

`layer::Layer<WIDTH, HIDDEN, QUERIES, KEYS, HEAD, E>::new(source, names)` resolves
seven matrices and up to four norm vectors. `layer::Names` supplies exporter
names explicitly. Required matrix shapes are checked, including query head width
that differs from model width. A present optional norm name must resolve and
have the correct finite values; `None` explicitly selects the mathematical
block's absent-weight behavior. Norm vectors are decoded once. Matrix payloads
remain encoded and borrowed. `Layer::block()` exposes the existing complete
mathematical block without checkpoint copies or filesystem services.

Tests load a real Safetensors layer, drop its index, and execute a block with
distinct model/head geometry against a scalar reference. They reject transposed
matrix shapes, invalid head ratios, missing named norms, incorrect norm widths
and non-finite norms. Common-source tests retain payloads after dropping GGUF or
ONNX wrappers and verify stateful external ONNX lookup. This is the loader path
for decoder layers; model-specific name mapping, pretrained stack execution and
tokenization remain unfinished.

### Hugging Face Qwen3 layer mapping

`qwen3::layer<WIDTH, HIDDEN, QUERIES, KEYS, HEAD, NAME_BYTES, S>` maps layer-local
names to `model.layers.{index}.…`. All four Qwen3 norm vectors are required.
Names are assembled with core formatting into a const-sized stack buffer; an
overflow returns `None` without querying a truncated identifier. `SmallLayer<E>`
uses Qwen3-0.6B geometry from `math::consts`. Embedding, final norm and output-head
names are exposed in `dynmodel::consts` for full-model composition.

The mapping follows the
[official Transformers Qwen3 implementation](https://raw.githubusercontent.com/huggingface/transformers/v4.51.3/src/transformers/models/qwen3/modeling_qwen3.py)
and the [published Qwen3-0.6B configuration](https://huggingface.co/Qwen/Qwen3-0.6B/raw/main/config.json).
The model has width 1024, intermediate width 3072, 16 query heads, eight KV heads,
head width 128, 28 layers and 151936 vocabulary entries. Arithmetic constants are
in the math constants module, rather than repeated in the loader.

The no_std host can execute one real pretrained layer on a deterministic input:

```sh
cargo build -p dynmodel --example tensor-host --profile nostd \
  --features example-runtime --target x86_64-unknown-linux-gnu \
  -Zbuild-std=core,alloc --offline
target/x86_64-unknown-linux-gnu/nostd/examples/tensor-host qwen-layer \
  /tmp/Qwen3-0.6B.safetensors 0
```

The downloaded official checkpoint contains 311 tensors in 1,503,300,328 bytes.
Its declared payload end matches the file length. Layers 0 and 27 loaded and
executed with their actual BF16 weights through core filesystem builtins; each
returned finite output and committed one KV token. This verifies real layer
loading/execution, not pretrained output parity against Transformers. Full-stack
inference on token IDs is verified below; tokenization and text generation remain unfinished.


### Full pretrained token inference

The no_std host now runs all 28 Qwen3-0.6B layers and the vocabulary head on
supplied token IDs. Two complete output rows match an independent F64 reference:
maximum absolute error about 6.402e-5, with matching greedy predictions.
See [Qwen3 benchmark instructions and validation scope](../../examples/tensor/QWEN3.md).
This advances the layer-only checks above to complete token-to-logits inference;
text tokenization/generation and all-backend execution remain outstanding.

### Autoregressive generation

The no_std Qwen3 host now feeds selected tokens back through the complete model.
`math::sampling::greedy` provides const-capacity output slots, an optional stop
ID and a caller-supplied transactional model step. Real generation from token
IDs `[9707,11]` yielded `[358,2776]`; both choices match independent F64 sequence
inference. See [generation commands and cache semantics](../../examples/tensor/QWEN3.md#autoregressive-token-generation).
Text tokenization/decoding and full-model execution on every backend remain open.
# Byte-level vocabulary pieces

`token::ByteLevel` reverses the [GPT-2 byte alphabet](https://github.com/openai/gpt-2/blob/master/src/encoder.py)
without allocation. `decode_into(piece, storage)` returns the written byte
prefix; invalid alphabet characters and insufficient capacity return `None`
without modifying storage. Concatenate pieces before UTF-8 validation because
tokens can split a Unicode character. This is an alphabet codec: vocabulary
lookup, BPE merges, pre-tokenization and added special tokens remain separate.
