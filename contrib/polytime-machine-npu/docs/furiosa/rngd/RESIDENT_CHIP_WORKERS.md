# Resident chip workers

`runtime/resident.rs` creates one Rayon pool when the EDF program is loaded.
Its thread count follows the number of active chip sessions.
Each NPU retains its own driver ring and PE handles throughout serving.

The upload phase runs each chip's HBM clears and input transfers on that pool.
All chips finish the phase before task argument tables are consumed.
The execution phase reuses the same workers for each chip's PE command group.
Collecting every result completes the full phase before returning its status.
A single chip calls its session directly.

Host output transfers keep their declared order, including any replicated
logical ranges from the EDF copy description. The caller retains every
input and output allocation throughout its DMA phase.

This replaces per-call thread creation for multi-chip task dispatch and
serial multi-chip weight uploads. Build with the existing gateway features:

```sh
cargo build -p wasm-direct --release --no-default-features --features npu,bench-http,tracing
```

Run the same VM gateway deployment and the single experiment client.
The client accepts `--timeout 7200` for the initial GPT weight placement.
Timed requests begin after that warm request has finished.
