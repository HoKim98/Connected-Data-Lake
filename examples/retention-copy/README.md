# Retention copy

```sh
just example retention-copy
```

추가 인자 없이 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.


This example measures batch sorting over retained slices from the ePipe buffer pool. The guest contains the workload and copying policies. The runner starts native `wasm-direct bench` processes and records their actual output.

## Layout

- `guest/src/experiment.rs`: allocator, retained views, batch sorting, payload validation and measurements.
- `runner/src/main.rs`: process repetition and policy rotation.
- `runner/src/analyze.rs`: completion, copy-volume and reserve checks over measurement files.
- `runner/src/proof_check.rs`: exhaustive allocation/copy state exploration for small model instances.

Build outputs and measurement files belong outside this repository. Use the workspace example runner or supply an existing executable, native guest library and a new external output directory:

```sh
RETENTION_REPETITIONS=15 wasm-direct-example-retention-copy bench /absolute/wasm-direct /absolute/libretention_copy_guest.so /absolute/new-output
retention-copy-analyze /absolute/new-output
retention-copy-proof-check
```

The native guest build enables its `std` feature. The runner uses the workspace `wasm-direct-example-base` configuration for its default build and output locations. The measured entry point is `retention/batch-stream`.

## Measurement

Each process receives 1,024 input buffers of 64 KiB. Each input contributes two retained views of 1 KiB and either 1 KiB or 8 KiB. A consumer sorts all views after collecting 8, 16, 32 or 64 inputs. It verifies payload checksums and the resulting order before releasing the batch.

The source region occupies 2 MiB. The allocator reports its actual slot capacity. Copied payload has a separate 1 MiB ceiling; allocator metadata, runtime allocations and input scratch are separate. The policies retain every view, copy every view immediately, copy the smallest individual view on allocation pressure, or copy a complete reference group on allocation pressure.

Timing includes input generation, copying policy, sorting and complete checksum consumption. Pool initialization and expected-checksum preparation precede timing. A `blocked` result records the closed pipeline's allocation/batch dependency with produced and consumed counts. Its elapsed time describes arrival at that state. Completion-time comparisons use completed streams.

The proof checker explores a mathematical model. Its running time is separate from the performance measurements.

## Heterogeneous admission and relational data

`guest/src/admission.rs` varies retained sizes by input and checks three copy reserves around the exact feasibility boundary. Its runner, analyzer and exhaustive proof checker are separate Cargo binaries under `runner/src`.

`guest/src/dataset.rs` filters actual TPC-H rows, retains three projected columns through shared source references, sorts a batch, and writes every selected row. `retention-dataset-prepare` extracts original left-relation records from a PCD1 snapshot. The measured guest reads those records through `wasm-direct bench`. `retention-dataset-analyze` compares every completed CSV with an independent SQL output using SHA-256.

```sh
retention-dataset-prepare /absolute/snapshot.pcd /absolute/new-left.rows
retention-dataset-runner /absolute/wasm-direct /absolute/libretention_copy_guest.so /absolute/left.rows /absolute/new-measurements
retention-dataset-analyze /absolute/new-measurements /absolute/sql-oracles
```

The SQL oracles use the original Parquet relation, the same price predicate and ordering by input batch, order key, price and original row identity. Oracle files are named `32-4000000.csv`, `32-6000000.csv`, `64-4000000.csv` and `64-6000000.csv`. Price thresholds use integer decimal coefficients at scale two. A source block contains at most 2,500 records. Admission planning scans the input before execution timing; execution timing includes the second input read, filtering, materialization, sorting, CSV formatting and output-buffer flush.
