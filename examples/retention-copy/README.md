# Retention copy

This example measures batch sorting over retained slices from the ePipe buffer pool. The guest contains the workload and copying policies. The runner starts native `wasm-direct bench` processes and records their actual output.

## Layout

- `guest/src/experiment.rs`: allocator, retained views, batch sorting, payload validation and measurements.
- `runner/src/main.rs`: process repetition and policy rotation.
- `runner/src/analyze.rs`: completion, copy-volume and reserve checks over measurement files.
- `runner/src/proof_check.rs`: exhaustive allocation/copy state exploration for small model instances.

Build outputs and measurement files belong outside this repository. Use the workspace example runner or supply an existing executable, native guest library and a new external output directory:

```sh
RETENTION_REPETITIONS=15 retention-copy-runner bench /absolute/wasm-direct /absolute/libretention_copy_guest.so /absolute/new-output
retention-copy-analyze /absolute/new-output
retention-copy-proof-check
```

The native guest build enables its `std` feature. The runner uses the workspace `example-runner` configuration for its default build and output locations. The measured entry point is `retention/batch-stream`.

## Measurement

Each process receives 1,024 input buffers of 64 KiB. Each input contributes two retained views of 1 KiB and either 1 KiB or 8 KiB. A consumer sorts all views after collecting 8, 16, 32 or 64 inputs. It verifies payload checksums and the resulting order before releasing the batch.

The source region occupies 2 MiB. The allocator reports its actual slot capacity. Copied payload has a separate 1 MiB ceiling; allocator metadata, runtime allocations and input scratch are separate. The policies retain every view, copy every view immediately, copy the smallest individual view on allocation pressure, or copy a complete reference group on allocation pressure.

Timing includes input generation, copying policy, sorting and complete checksum consumption. Pool initialization and expected-checksum preparation precede timing. A `blocked` result records the closed pipeline's allocation/batch dependency with produced and consumed counts. Its elapsed time describes arrival at that state. Completion-time comparisons use completed streams.

The proof checker explores a mathematical model. Its running time is separate from the performance measurements.
