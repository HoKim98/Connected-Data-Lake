# AI inference service

HTTP guests for Qwen3-0.6B, using `wasm-direct-core` and
`wasm-direct-http`.

## Development

```sh
just dev-ai-inference
```

The command downloads model assets, compiles the PolyASM HTTP guests,
builds the Polytime gateway and starts it at `127.0.0.1:8000`.
Set `AI_INFERENCE_TOOLCHAIN` to an installed Rust toolchain providing the
PolyASM target, Cranelift backend and matching Rust library sources.
Guest builds compile `core` and `alloc` with that toolchain.

`GET /v1/models` returns the model catalog through the Polytime interpreter.
Chat inference is unavailable. The gateway CLI depends on `std`; the guest
uses `no_std`.

| Variable | Default |
| --- | --- |
| `AI_INFERENCE_ADDR` | `127.0.0.1:8000` |
| `AI_INFERENCE_MODEL_DIR` | `./data/ai-inference/Qwen3-0.6B` |
| `AI_INFERENCE_TARGET` | `polyasm32-unknown-unknown` |
| `AI_INFERENCE_TARGET_DIR` | `./target/ai-inference` |
| `AI_INFERENCE_TOOLCHAIN` | `polyasm-ai-inference` |

`AI_INFERENCE_TARGET` selects the guest target for both compilation and
gateway discovery. It also accepts `polyasm64-unknown-unknown`.

## Model assets

`just _ai-inference-model` downloads Qwen3-0.6B weights, configuration,
tokenizer files and Unicode character-category data.

Downloads use temporary `.part` files and are renamed after completion.
Existing nonempty files are reused.

## Guest build

`models` declares `GET /v1/models` and returns the development model catalog.
Tracing is disabled by default. Set `POLYASM_TOOLCHAIN` to the toolchain
name and `GUEST_BUILD` to the guest output directory.

```sh
rustup run "$POLYASM_TOOLCHAIN" cargo build \
  -p wasm-direct-service-ai-inference-models \
  --target polyasm32-unknown-unknown \
  --target-dir "$GUEST_BUILD" \
  --profile nostd --no-default-features -Zbuild-std=core,alloc --offline
```

To check Wasm source compatibility:

```sh
cargo check -p wasm-direct-service-ai-inference-models \
  --target wasm32-unknown-unknown --profile nostd \
  -Zbuild-std=core,alloc --offline
```

See [text encoding](../../examples/tensor/QWEN3.md#ordinary-text-encoding)
for tokenizer usage and validation commands.
