# AI inference service

HTTP guests on `wasm-direct-core` and `wasm-direct-http`. One model crate
holds everything the served models share, and one crate under
`services/ai-inference/<model>` serves each model.

| Crate                                                                     | Path                                                           | Role                                                                                                                                                                                                                                                       |
| ------------------------------------------------------------------------- | -------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `cdl-model-ai-inference`                                                  | `models/ai-inference`                                          | The model crate: OpenAI request decoding, response and stream encoding, tokenizer and chat templates, the sampler, the generation loop, shared layer blocks and the HTTP registration macro                                                                |
| `wasm-direct-service-ai-inference-gpt-oss-120b`                           | `services/ai-inference/gpt-oss-120b`                           | GPT-OSS-120B at `POST /v1/chat/completions`: its configuration, its modules in the structure of the reference model and their literals, plus one invocation of the registration macro                                                                      |
| `wasm-direct-service-ai-inference-gpt-oss-20b`                            | `services/ai-inference/gpt-oss-20b`                            | GPT-OSS-20B at `POST /v1/chat/completions`: its configuration, its modules in the structure of the reference model and their literals, plus one invocation of the registration macro                                                                       |
| `wasm-direct-service-ai-inference-gpt-oss-20b-v2026-3`                    | `services/ai-inference/gpt-oss-20b-v2026.3`                    | GPT-OSS-20B of the Furiosa 2026.3 checkpoint at `POST /v1/chat/completions`: its configuration, its modules in the structure of the reference model and their literals, plus one invocation of the registration macro                                      |
| `wasm-direct-service-ai-inference-meta-llama-3-1-8b-instruct-fp8-dynamic` | `services/ai-inference/meta-llama-3.1-8b-instruct-fp8-dynamic` | Meta-Llama-3.1-8B-Instruct-FP8-dynamic at `POST /v1/completions` and `POST /v1/chat/completions`: its configuration, its modules in the structure of the reference model and their literals, plus one invocation of the registration macro                 |
| `wasm-direct-service-ai-inference-llama-3-1-8b-instruct`                  | `services/ai-inference/llama-3.1-8b-instruct`                  | Llama-3.1-8B-Instruct at `POST /v1/completions` and `POST /v1/chat/completions`: its configuration, its modules in the structure of the reference model and their literals, plus one invocation of the registration macro                                  |
| `wasm-direct-service-ai-inference-llama-3-1-8b-instruct-v2026-3`          | `services/ai-inference/llama-3.1-8b-instruct-v2026.3`          | Llama-3.1-8B-Instruct of the Furiosa 2026.3 checkpoint at `POST /v1/completions` and `POST /v1/chat/completions`: its configuration, its modules in the structure of the reference model and their literals, plus one invocation of the registration macro |
| `wasm-direct-service-ai-inference-qwen2-5-0-5b-instruct`                  | `services/ai-inference/qwen2.5-0.5b-instruct`                  | Qwen2.5-0.5B-Instruct at `POST /v1/completions` and `POST /v1/chat/completions`: its configuration, its modules in the structure of the reference model and their literals, plus one invocation of the registration macro                                  |

Each `services/ai-inference/<model>` crate holds only the code a converter
emits from its reference model and one invocation of the registration macro
`cdl_model_ai_inference::serve!`. The macro expands to the
`#[::wasm_direct_http::offload]` handler that serves the model type, and
that handler is the crate's single exposure. The RNGD compiler route and the
gateway offload route both take `services/ai-inference/gpt-oss-120b` and
`services/ai-inference/qwen2.5-0.5b-instruct` as they stand.

## Development

```sh
just dev-ai-inference
```

The command compiles every `services/ai-inference/<model>` crate as a
PolyASM HTTP guest (`just build-ai-inference-guests`), builds the Polytime
gateway and starts it at `127.0.0.1:8000`. `AI_INFERENCE_TOOLCHAIN` names an
installed PolyASM toolchain with its Rust library sources;
`polyasm-stage1-llvm` builds the guest through the LLVM lane. Guest builds
compile `core` and `alloc` with that toolchain.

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

The `wasm-direct-core/tracing` feature turns on the events of a guest.
`just build-ai-inference-guests` builds every
`services/ai-inference/<model>` crate for `AI_INFERENCE_TARGET` into
`AI_INFERENCE_TARGET_DIR/guest`. GPT-OSS-120B lands as
`AI_INFERENCE_TARGET_DIR/guest/<target>/nostd/wasm_direct_service_ai_inference_gpt_oss_120b.poly`:
the RNGD compiler reads that module, and the goal 3 arm of the
`examples/furiosa-npu-driver-rngd` runner's `experiment` serves it through
`--guest`. Qwen2.5-0.5B-Instruct lands beside it as
`wasm_direct_service_ai_inference_qwen2_5_0_5b_instruct.poly` and reads the
checkpoint directory `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct`:
its `config.json`, `tokenizer.json` and `model.safetensors`, the link to the
published `params-*/model.safetensors` that carries every decoder weight and
each layer's `rotary_emb.cos_sin_cache`.
