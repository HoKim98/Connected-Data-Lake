# GPU correctness validation

`runner/src/gpu.rs` runs Polytime-emitted PTX through the installed CUDA driver.
The harness uses core file builtins, is `no_std`, and requires the optional
`example-gpu` feature. The tensor and importer libraries do not depend on
the CUDA driver.

## Build

Build on Linux with the CUDA driver linker library `libcuda.so` available:

```sh
cargo build -p wasm-direct-example-tensor --bin wasm-direct-example-tensor --profile nostd \
  --features example-gpu --target x86_64-unknown-linux-gnu \
  -Zbuild-std=core,alloc --offline
```

## Prepare and execute

[Compile and inspect a tensor guest](README.md#polyasm-execution), then set:

| Variable | Meaning |
| --- | --- |
| `GUEST` | Compiled PolyASM image |
| `MEMORY` | Initial-memory image generated from that guest |
| `RECORD` | `polyasm_entry` record from the inspection output |
| `PTX` | PTX output path |
| `REPORT` | JSON result path |
| `DEVICE` | CUDA device ordinal |

```sh
target/debug/wasm-direct build --machine ptx --machine-record "$RECORD" \
  --machine-memory "$MEMORY" --machine-output "$PTX" "$GUEST"
target/x86_64-unknown-linux-gnu/nostd/wasm-direct-example-tensor gpu \
  "$PTX" "$MEMORY" "$REPORT" "$DEVICE" 0 42
```

Run the second command on the GPU machine, with the executable, PTX and memory
image accessible there. A remote machine may use different file paths.

The arguments after `gpu` are `PTX MEMORY REPORT DEVICE ORDINAL EXPECTED`.
The selected record is emitted first, so its launch ordinal is zero.
Record numbers depend on compilation. CUDA device ordinals may differ from
`nvidia-smi` indexes.

Use the same memory image for emission and execution. Its length determines
the initial stack top. A different guest or pointer width requires its own
memory image. PTX must be UTF-8 without embedded NUL bytes.

## Result contract

The harness launches one thread, synchronizes, reads the full result,
releases its allocations and restores the previous CUDA context.
The combined verification entry returns 42 when all kernel checks succeed.

The JSON report contains `device`, `ordinal`, `result`, `expected` and
`error`. A driver failure uses a null result and reports its stage and
numeric status. A mismatch or driver failure produces an unsuccessful exit
status. Input and file errors can occur before a report is created.

This harness checks correctness; it does not measure parallel throughput
or automatic heterogeneous placement.
