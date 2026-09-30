# Resident result transfer batch

`runtime/resident.rs` separates PE execution and host result transfer.
`execute` uploads inputs, assigns device blocks and completes the PE tasks.
It retains the current blocks and input identities in the resident stage.
`download_results` collects public outputs and mutable inputs in one
DeviceToHost descriptor vector per chip, then submits that vector once.
Each host destination retains exclusive ownership through DMA completion.

`offload.rs` first passes its immutable input spans to `execute`.
It releases those spans and their borrowed storage before borrowing the
mutable input destinations. Output storage and mutable input storage use
separate vectors. The single result transfer updates both sets of arrays.
The ordinary Rust caller receives all changes before its marked call returns.

Tensor generations and host mirrors advance after the combined transfer.
The public `invoke` entry composes execution with public-output transfer;
`download_mutables` also uses the common result-transfer implementation.
Host output timing now includes the combined public and mutable download.

Build the serving executable with:

```sh
CARGO_TARGET_DIR=/mnt/build/connected-data-lake/target cargo build -p wasm-direct --release --no-default-features --features npu,bench-http,tracing
```

The same-VM Qwen request uses16 tokens, one warmup and three timed calls.
Its result path is
`experiments/rngd-gateway-20260929T090842/qwen-gateway-result-batch.json`.
