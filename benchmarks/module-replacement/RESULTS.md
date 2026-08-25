# Wasm module replacement — results

**There are no results. No run of this campaign is recorded in this
directory.**

This file is deliberately empty of measurements. Any number appearing here
must come from a completed run of the exact command in
[`README.md`](README.md), with the resulting `wasm-replacement-report.json`
stored under `data/raw/`.

## What a completed run would put here

The shape is fixed by the report schema, so it can be stated without inventing
values:

| Table | Rows | Columns |
| --- | ---: | --- |
| Raw rows | 144 | `pair_id`, `workload`, `engine`, `position`, `start_ns`, `stop_ns`, `elapsed_ns` |
| Per-cell | 16 | workload × order × engine: samples (9), min, median, max elapsed ns |
| Paired deltas | 72 | per pair: `wasmtime` elapsed minus `polyasm` elapsed, and the exact ratio |
| Oracle outcomes | 144 | one per execution: expected identity, observed identity, equal |
| Route-only authority | 1 | response bytes (20), three intervals with `syscr == 0`, idle-tick and CPU bounds, canonical-JSON check |

The four workload cells are `hello-bench-empty`, `hello-foo`, `get-http` and
`log-filter-http`; the two orders are `polyasm`-first and `wasmtime`-first;
9 trials per cell per order.

Units are nanoseconds on `CLOCK_MONOTONIC_RAW`.

## Why the tables are not filled from elsewhere

The campaign's report is the only admissible source, because it is what binds
each timing to its pair identity, its position within the pair, its verified
output oracle and the runtime identity the campaign checked. A timing detached
from that binding cannot be attributed to an engine, an order or a workload,
and an unpaired timing cannot support the comparison the campaign exists to
make.
