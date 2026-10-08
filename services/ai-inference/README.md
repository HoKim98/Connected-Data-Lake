# AI inference service

HTTP guests on `wasm-direct-core` and `wasm-direct-http`.

| Crate          | Role                                                                                               |
| -------------- | -------------------------------------------------------------------------------------------------- |
| `chat`         | `POST /v1/chat/completions` for Qwen3-0.6B through the shared Qwen3 decoder of `dynmodel`          |
| `front`        | The model-agnostic OpenAI serving front of plain PolyASM guests ([front](front/README.md))         |
| `gpt-oss-120b` | `POST /v1/chat/completions` through the GPT-OSS-120B guest of `examples/ai-inference/gpt-oss-120b` |
| `models`       | `GET /v1/models` with the development model catalog                                                |
| `protocol`     | The borrowed OpenAI request, response and stream types the guests share                            |

## Development

```sh
just dev-ai-inference
```

The command downloads model assets, compiles the `chat` and `models`
PolyASM HTTP guests, builds the Polytime gateway and starts it at
`127.0.0.1:8000`. Set `AI_INFERENCE_TOOLCHAIN` to an installed Rust
toolchain providing the PolyASM target, Cranelift backend and matching Rust
library sources. Guest builds compile `core` and `alloc` with that toolchain.

The gateway runs both guests through the Polytime interpreter. The gateway
CLI depends on `std`; the guests use `no_std`.

| Variable                  | Default                          |
| ------------------------- | -------------------------------- |
| `AI_INFERENCE_ADDR`       | `127.0.0.1:8000`                 |
| `AI_INFERENCE_MODEL_DIR`  | `./data/ai-inference/Qwen3-0.6B` |
| `AI_INFERENCE_TARGET`     | `polyasm32-unknown-unknown`      |
| `AI_INFERENCE_TARGET_DIR` | `./target/ai-inference`          |
| `AI_INFERENCE_TOOLCHAIN`  | `polyasm-ai-inference`           |

`AI_INFERENCE_TARGET` selects the guest target for both compilation and
gateway discovery. It also accepts `polyasm64-unknown-unknown`.
`AI_INFERENCE_MODEL_DIR` also names the model directory `chat` reads, fixed
when the guest builds.

## Model assets

`just _ai-inference-model` downloads Qwen3-0.6B weights, configuration,
tokenizer files and Unicode character-category data.

Downloads write temporary `.part` files and rename them after completion.
Existing nonempty files stay as they are.

## Guest build

The `tracing` feature of each guest turns on the events of
`wasm-direct-core`. Set `POLYASM_TOOLCHAIN` to the toolchain name and
`GUEST_BUILD` to the guest output directory.

```sh
rustup run "$POLYASM_TOOLCHAIN" cargo build \
  -p wasm-direct-service-ai-inference-models \
  --target polyasm32-unknown-unknown \
  --target-dir "$GUEST_BUILD" \
  --profile nostd --no-default-features -Zbuild-std=core,alloc --offline
```

The same sources check for Wasm:

```sh
cargo check -p wasm-direct-service-ai-inference-models \
  --target wasm32-unknown-unknown --profile nostd \
  -Zbuild-std=core,alloc --offline
```

[Text encoding](../../examples/tensor/QWEN3.md#ordinary-text-encoding)
describes the tokenizer the decoder reads.
