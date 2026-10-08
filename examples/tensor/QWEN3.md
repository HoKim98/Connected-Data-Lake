# Qwen3-0.6B decoder benchmark

The `no_std` tensor host loads a Qwen3-0.6B Safetensors checkpoint and runs
its decoder blocks, final normalization and vocabulary head. Weights remain
encoded and each layer owns a KV cache. Files and timing use core builtins.

## Build

```sh
cargo build -p wasm-direct-example-tensor --bin wasm-direct-example-tensor --profile nostd \
  --features example-runtime --target x86_64-unknown-linux-gnu \
  -Zbuild-std=core,alloc --offline
```

Set `MODEL_DIR` to a directory containing the model's weights, vocabulary,
merges and Unicode category data. The inference service's
`just _ai-inference-model` downloader accepts `AI_INFERENCE_MODEL_DIR`
for that destination. Set `OUTPUT` separately for each output file below.

## Token logits

```sh
target/x86_64-unknown-linux-gnu/nostd/wasm-direct-example-tensor qwen \
  "$MODEL_DIR/model.safetensors" "$OUTPUT" 9707 11
```

Trailing arguments are prompt token IDs. Output is little-endian f32,
with one vocabulary-sized row per input token. This example uses Qwen3-0.6B's
const geometry; it does not infer arbitrary model architectures from metadata.

`Block::token` performs embedding lookup, the decoder stack, final
normalization and head projection. All caches must have matching positions and
spare capacity. A failed step rewinds their visible prefixes.

## Autoregressive token generation

```sh
target/x86_64-unknown-linux-gnu/nostd/wasm-direct-example-tensor qwen-generate \
  "$MODEL_DIR/model.safetensors" "$OUTPUT" 2 9707 11
```

The generation count precedes the prompt IDs. Output is little-endian u64
token IDs, including EOS if selected. The example's output capacity is
`QWEN_GENERATION_CAPACITY` in `contrib/dynmodel/src/consts.rs`.

`sampling::greedy<VOCABULARY, CAPACITY>` returns optional token slots.
Unused slots remain `None`. Zero requested output performs no model calls.
The final emitted token is not fed back automatically; feed it next to
continue with the existing cache.

## Token decoding

```sh
target/x86_64-unknown-linux-gnu/nostd/wasm-direct-example-tensor qwen-decode \
  "$MODEL_DIR/vocab.json" "$OUTPUT" 358 2776
```

Vocabulary strings remain borrowed from JSON. Output preserves raw bytes,
including incomplete UTF-8. Special IDs absent from the base vocabulary
are rejected.

## Pre-tokenized pieces

```sh
target/x86_64-unknown-linux-gnu/nostd/wasm-direct-example-tensor qwen-encode-pieces \
  "$MODEL_DIR/vocab.json" "$MODEL_DIR/merges.txt" "$OUTPUT" Hello ,
```

Each trailing argument is one piece with boundaries supplied by the caller.
The command writes little-endian u64 IDs. Vocabulary and merge indexes use
binary search and caller-owned storage.

## Ordinary text encoding

```sh
target/x86_64-unknown-linux-gnu/nostd/wasm-direct-example-tensor qwen-encode-text \
  "$MODEL_DIR/vocab.json" "$MODEL_DIR/merges.txt" \
  "$MODEL_DIR/DerivedGeneralCategory.txt" "$OUTPUT" 'Hello, world!'
```

`pretoken::Pieces` applies the Qwen split rules before byte-level BPE.
`unicode::Categories` reads Unicode general-category data supplied by the
caller. Its version must match the tokenizer. Arrays provide const capacity;
slices and owned buffers provide runtime capacity.

Special-token spellings in ordinary text are not promoted to special IDs.

## Text-chat prompts

`dynmodel::chat::Qwen3` formats system, user and assistant messages, including
assistant reasoning history and an optional non-thinking generation prefix.
Token IDs have const-generic defaults and optional runtime overrides. Tools
and multimodal messages require a separate template.

The inference protocol's `prompt::qwen3` decodes request strings into a
caller-owned UTF-8 buffer. Pass its fragments to `dynmodel::encode::Encoder`:
adjacent text fragments share BPE segmentation, while explicit template tokens
form boundaries. The encoder uses caller-owned text, merge and token buffers;
capacity or vocabulary failures clear the token output.

`runner/src/chat.rs` checks this pipeline against model vocabulary and merge files.
Export `QWEN_TOKENIZER_DIR` as the tokenizer asset directory, including
`DerivedGeneralCategory.txt`, and set `CHAT_CHECK` to an executable output path:

```sh
cargo build -p dynmodel -p wasm-direct-service-ai-inference-protocol \
  --features wasm-direct-core/foreign-lang-items --offline
rustc --edition 2024 --test examples/tensor/runner/src/chat.rs \
  --extern dynmodel=target/debug/libdynmodel.rlib \
  --extern wasm_direct_service_ai_inference_protocol=target/debug/libwasm_direct_service_ai_inference_protocol.rlib \
  -L dependency=target/debug/deps -o "$CHAT_CHECK"
"$CHAT_CHECK"
```

## Validation

### Chat engine

`inference-host` uses the service's request parser, tokenizer, decoder and
text decoding with core filesystem and clock builtins. Set `REQUEST` to a
JSON request file and `REPORT` to the output path:

```sh
cargo build -p wasm-direct-example-tensor \
  --bin inference-host --profile nostd --features inference \
  --target x86_64-unknown-linux-gnu --offline
target/x86_64-unknown-linux-gnu/nostd/inference-host \
  "$MODEL_DIR" "$REQUEST" "$REPORT"
```

Example request:

```json
{"model":"Qwen/Qwen3-0.6B","messages":[{"role":"user","content":"Hello, world!"}],"max_tokens":2}
```

The report contains generated `content`, `finish_reason`, `prompt_tokens`,
`completion_tokens` and `elapsed_nanoseconds`. Timing includes asset loading,
tokenizer preparation and inference. This executable exercises the shared
engine directly; HTTP transport and Polytime execution require the gateway.

### Numerical and tokenizer checks

The examples include independent numerical tests for projections, attention,
decoder blocks and cache rollback. Full model execution across all Polytime
backends is incomplete.

`runner/src/pretoken-reference.rs` is an optional comparison against PCRE2 Unicode
regular expressions. It requires the PCRE2 development library.
Set `QWEN_UCD_REFERENCE` to the absolute category-data path and
`REFERENCE_TEST` to an executable output path:

```sh
cargo build -p dynmodel --features wasm-direct-core/foreign-lang-items --offline
rustc --edition 2024 --test examples/tensor/runner/src/pretoken-reference.rs \
  --extern dynmodel=target/debug/libdynmodel.rlib -L dependency=target/debug/deps \
  -o "$REFERENCE_TEST"
"$REFERENCE_TEST"
```

Export `QWEN_UCD_REFERENCE` before compilation; the test embeds that file.
The ordinary `dynmodel` unit tests require no PCRE2 installation.
