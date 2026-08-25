# S3 object-store throughput — results

**There are no results. No run of this benchmark is recorded in this
directory.**

This file is deliberately empty of measurements. Any number appearing here
must come from a completed run of the command in [`README.md`](README.md),
with the `warp` JSON documents stored under `data/raw/`.

## What a completed run would put here

| Table | Rows per epoch | Columns |
| --- | ---: | --- |
| Per cell | 28 | store, operation, object size, concurrency, duration, operations/s, throughput, latency percentiles as reported by `warp --full` |
| Store comparison | 14 | operation × size: gateway ÷ MinIO for each reported metric |
| Size scaling | 4 | store × operation: the metric across the seven sizes |
| Epoch stability | 28 | per cell: spread across epochs |

The seven object sizes are 4 KiB, 16 KiB, 64 KiB, 256 KiB, 1 MiB, 4 MiB and
16 MiB; concurrency is 20; each cell runs 60 s.

## Why the tables are not filled from elsewhere

Each `warp` JSON document is bound to its cell by its filename — store,
operation, duration, concurrency and size — and to its epoch by the
timestamped directory containing it. A throughput figure detached from those
five parameters cannot be attributed to a store or a size, and a figure
detached from its epoch cannot be checked for stability across repeats, which
is the only reason to run 100 epochs.
