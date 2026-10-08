# AI inference service

HTTP guests on `wasm-direct-core` and `wasm-direct-http`. One model crate
holds everything the served models share, and one crate under
`services/ai-inference/<model>` serves each model.

| Crate                                           | Path                                 | Role                                                                                                                                                                                        |
| ----------------------------------------------- | ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cdl-model-ai-inference`                        | `models/ai-inference`                | The model crate: OpenAI request decoding, response and stream encoding, tokenizer and chat templates, the sampler, the generation loop, shared layer blocks and the HTTP registration macro |
| `wasm-direct-service-ai-inference-gpt-oss-120b` | `services/ai-inference/gpt-oss-120b` | GPT-OSS-120B at `POST /v1/chat/completions`: its configuration and its modules in the structure of the reference model, plus one invocation of the registration macro                       |

Each `services/ai-inference/<model>` crate holds only the code a converter
emits from its reference model and one invocation of the registration macro
`cdl_model_ai_inference::serve!`. The macro expands to the
`#[::wasm_direct_http::offload]` handler that serves the model type, and
that handler is the crate's single exposure. The RNGD compiler route and the
gateway offload route both take `services/ai-inference/gpt-oss-120b` as it
stands.

## Development

```sh
just dev-ai-inference
```

The command compiles every `services/ai-inference/<model>` crate as a
PolyASM HTTP guest (`just build-ai-inference-guests`), builds the Polytime
gateway and starts it at `127.0.0.1:8000`. Set `AI_INFERENCE_TOOLCHAIN` to an installed Rust
toolchain providing the PolyASM target, Cranelift backend and matching Rust
library sources. Guest builds compile `core` and `alloc` with that toolchain.

The gateway runs the guests through the Polytime interpreter. The gateway
CLI depends on `std`; the guests use `no_std`.

| Variable                  | Default                     |
| ------------------------- | --------------------------- |
| `AI_INFERENCE_ADDR`       | `127.0.0.1:8000`            |
| `AI_INFERENCE_TARGET`     | `polyasm32-unknown-unknown` |
| `AI_INFERENCE_TARGET_DIR` | `./target/ai-inference`     |
| `AI_INFERENCE_TOOLCHAIN`  | `polyasm-ai-inference`      |

`AI_INFERENCE_TARGET` selects the guest target for both compilation and
gateway discovery. It also accepts `polyasm64-unknown-unknown`.

## Guest build

The `tracing` feature of each guest turns on the events of
`wasm-direct-core`. `just build-ai-inference-guests` builds every
`services/ai-inference/<model>` crate for `AI_INFERENCE_TARGET` into
`AI_INFERENCE_TARGET_DIR/guest`.
