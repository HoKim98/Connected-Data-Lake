# AI inference service

This directory contains the HTTP guests for the inference gateway. Development
is in progress; chat inference is not available yet.

## Development command

`just dev-ai-inference` downloads the pinned Qwen3-0.6B model and tokenizer,
builds the PolyASM model-discovery guest, builds the gateway with only the
Polytime engine, and starts it at `127.0.0.1:8000`. Currently the guest build
fails at the linkage issue below, so the command does **not** yet start a
working inference service.

The downloaded revision is `c1899de289a04d12100db370d81485cdf75e47ca`.
Downloads are written to `.part` files and renamed only after curl succeeds.
Existing nonempty files are reused. The downloader is also available as
`just _ai-inference-model`; all seven files have been downloaded successfully
from an empty destination.

Environment overrides:

| Variable | Default |
| --- | --- |
| `AI_INFERENCE_ADDR` | `127.0.0.1:8000` |
| `AI_INFERENCE_MODEL_DIR` | `./data/ai-inference/Qwen3-0.6B` |
| `AI_INFERENCE_TARGET_DIR` | `./target/ai-inference` |
| `AI_INFERENCE_TOOLCHAIN` | `polyasm-tensor` |

The custom Rust toolchain must currently be installed. The command uses its
native PolyASM target, with an isolated guest build directory, and does not
enable Wasmtime or Wasmer. The existing gateway CLI still depends on `std`;
removing that dependency remains part of the overall implementation work.

## Model discovery guest

`models` declares `GET /v1/models` through `wasm-direct-http::offload` and uses
the core HTTP builtins to send the development model catalog. It is `no_std`,
with tracing disabled by default.

```sh
rustup run polyasm-tensor cargo build \
  -p wasm-direct-service-ai-inference-models \
  --target polyasm32-unknown-unknown \
  --target-dir /tmp/ai-inference-polyasm-build \
  --profile nostd --no-default-features --offline
```

The current build reaches final linkage but rejects
`wasm-direct::runtime::abort` as an unknown host syscall. This is a compiler
integration issue: the frontend already defines dedicated runtime-work
operations, while the Rust interchange path leaves this call as `HostCall8`.
It must select the dedicated operation before closing relocations. Adding a
second raw syscall definition would bypass that existing operation model.

No successful gateway request or inference execution is claimed by this
catalog source alone.

The guest and its HTTP dependency pass the Wasm `no_std` type check:

```sh
cargo check -p wasm-direct-service-ai-inference-models \
  --target wasm32-unknown-unknown --profile nostd \
  -Zbuild-std=core,alloc --offline
```

This separates source/type compatibility from the unresolved PolyASM final
linkage above. It does not establish Wasm runtime execution.
