# Lakehouse Q6 — results

**There are no results.** No completed run exists in this directory.

A run was attempted on 2026-08-25 and failed before producing any timing. The
attempt is recorded in `data/raw/ATTEMPT.txt` and
`data/raw/attempt-2026-08-25-polyasm.stderr.txt`. Its outcome, verbatim:

| Field | Value |
| --- | --- |
| stdout | empty |
| exit | non-zero, `Error { kind: InvalidData }` |
| bootstrap line | `queries=1 input_bytes_per_query=22987810715 output_bytes_per_query=8 epoch=1 fingerprint=5005582183618622366 optimal=0` |
| trap | `PolyASM Trap in function 12830 at instruction 3538701` |
| rejections | `stage=bootstrap-execute`, then `stage=bootstrap` |

The single quantity that run *did* produce is a declared demand figure, not a
measurement of anything: `input_bytes_per_query = 22 987 810 715` — the
22.99 GB of Parquet the guest's workload declares it will read for one query.
It is a bound the runner bound into the workload before execution, not an
observed byte count, and it is listed here only because it is the one number
in the transcript.

This file is otherwise deliberately empty of measurements. Any number
appearing here must come from a completed run of the exact commands in
[`README.md`](README.md), with the runner transcripts stored under
`data/raw/`.

## What a completed run would put here

| Table | Rows | Columns |
| --- | ---: | --- |
| Per engine-order cell | 4 | label, order, engine, result, warmup, samples, min ns, median ns, mean ns, p95 ns, max ns |
| Result parity | 4 | engine, order, returned result, oracle `123304268884637`, equal |
| Order sensitivity | 2 | engine: median when run first ÷ median when run second |
| Engine comparison | 2 | order: PolyASM median ÷ Wasmtime median |

Units are nanoseconds per timed invocation, as printed by the runner. Sample
count is whatever `--samples` was set to; the shape recorded in
[`README.md`](README.md) is 2 warmups and 5 timed samples per cell.

## Why the tables are not filled from elsewhere

The runner's own transcript is the only admissible source. Each line binds the
statistics to a result that the runner already checked against the oracle and
against its own first invocation, on a specific file set, at a specific depth,
with a specific eDMA backend and queue capacity. A latency detached from that
binding cannot be attributed to a query, a dataset or an engine.
