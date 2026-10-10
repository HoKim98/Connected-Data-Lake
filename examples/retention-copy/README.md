# Retention copy

```sh
just example retention-copy
```

인자를 생략하면 기본 예제를 실행합니다. 옵션은 `--help`로 확인합니다.

This example measures batch sorting over retained slices from the ePipe buffer pool. The guest contains the workload and copying policies. The runner starts native `wasm-direct bench` processes and records their actual output. The output root is a wasm-direct-fs root: every guest stores its `result.csv`, `rows.csv` and `failure.txt` through wasm-direct-fs in a result directory of that root, and the analyzers read them back the same way.

## Layout

- `guest/src/experiment.rs`: allocator, retained views, batch sorting, payload checksums and measurements.
- `runner/src/main.rs`: the command line, the default build and the batch-stream run.
- `runner/src/record.rs`: the recorded `wasm-direct bench` process and the summary statistics.
- `runner/src/stream.rs`: batch-stream repetition, policy rotation, and the summary of the measurement files.

Build outputs and measurement files belong outside this repository. Use the workspace example runner or supply an existing executable, native guest library and a new external output directory:

```sh
wasm-direct-example-retention-copy --repetitions 15 bench /absolute/wasm-direct /absolute/libretention_copy_guest.so /absolute/new-output
wasm-direct-example-retention-copy analyze /absolute/new-output
```

The native guest build enables its `std` feature. The default run builds with `--cargo` (`CARGO`, default `cargo`) into `--cargo-target-dir` (`CARGO_TARGET_DIR`, default `target` under the repository root) and writes its output root under `--example-data-root` (`EXAMPLE_DATA_ROOT`, default `examples` under the Cargo target directory). The measured entry point is `retention/batch-stream`.

## Measurement

Each process receives 1,024 input buffers of 64 KiB. Each input contributes two retained views of 1 KiB and either 1 KiB or 8 KiB. A consumer sorts all views after collecting 8, 16, 32 or 64 inputs. It folds the payload checksum of every view before releasing the batch.

The source region occupies 2 MiB. The allocator reports its actual slot capacity. Copied payload has a separate 1 MiB ceiling; allocator metadata, runtime allocations and input scratch are separate. The policies retain every view, copy every view at retention, copy the smallest individual view on allocation pressure, or copy a complete reference group on allocation pressure.

Timing includes input generation, copying policy, sorting and complete checksum consumption. Pool initialization precedes timing. A `blocked` result records the closed pipeline's allocation/batch dependency with produced and consumed counts. Its elapsed time describes arrival at that state. Completion-time comparisons use completed streams.

## Heterogeneous admission and relational data

`guest/src/admission.rs` varies retained sizes by input and checks three copy reserves around the exact feasibility boundary. `runner/src/admission.rs` records and summarizes it through the `admission` and `admission-analyze` commands; `--policies` (`RETENTION_POLICIES`) names the policies it rotates.

`guest/src/dataset.rs` filters actual TPC-H rows, retains three projected columns through shared source references, sorts a batch, and writes every selected row. The commands of `runner/src/dataset.rs` drive it: `dataset-prepare` extracts original left-relation records from a PCD1 snapshot, `dataset` imports those records into the wasm-direct-fs root and records the measured guest reading them through `wasm-direct bench`, and `dataset-analyze` summarizes every measurement.

```sh
wasm-direct-example-retention-copy dataset-prepare /absolute/snapshot.pcd /absolute/new-left.rows
wasm-direct-example-retention-copy dataset /absolute/wasm-direct /absolute/libretention_copy_guest.so /absolute/new-measurements /absolute/left.rows
wasm-direct-example-retention-copy dataset-analyze /absolute/new-measurements
```

Every `rows.csv` orders the selected rows by input batch, order key, price and original row identity. Price thresholds use integer decimal coefficients at scale two. A source block contains at most 2,500 records. The guest reads the whole input from wasm-direct-fs and scans it for admission planning before execution timing; execution timing includes filtering, materialization, sorting and CSV formatting, and the guest stores `rows.csv` and `result.csv` after the timing.
