# ePipe exact-contract campaign — results

**There are no results. No run of this campaign is recorded in this
directory.**

This file is deliberately empty of measurements. It is not a placeholder to be
filled from another source: any number appearing here must come from a
completed run of the exact command in [`README.md`](README.md), on hardware
satisfying the preconditions listed there, with the resulting `--report` JSON
and `--output` evidence tree stored under `data/raw/`.

## What a completed run would put here

For the record, so that a future run's report can be transcribed without
inventing a shape:

| Section | Rows | Columns |
| --- | ---: | --- |
| Primary, per row | 2 880 | placement, seed, fold, block, repetition or warmup, arm, elapsed ns, bytes, terminal identity, oracle |
| Primary, per cell | 8 | placement/seed cell × fold: per-arm median elapsed ns, and the `guest ÷ pipe` and `guest ÷ tcp` block ratios |
| Capability | 14 | one positive case, thirteen typed negative cases, each with its expected rejection stage and reason |
| Auxiliary profile | 6 | stream size × fold: RSS slope, largest-RSS ratio, cgroup slope, largest-cgroup ratio, PID peak |
| Auxiliary futex | 2 | the producer/guest pair and its contended control |
| Size sweep | per contract | chunk size, per-arm elapsed ns |
| Geometry sweep | per contract | geometry, per-arm elapsed ns |

Units throughout are nanoseconds on `CLOCK_MONOTONIC_RAW`, bounded by
`prepared-before-first-peer-spawn-through-declared-peer-completion`.

## Why the tables are not filled from elsewhere

The campaign's own report is the only admissible source for these numbers,
because the report is what binds them to the protected contract digests, the
execution-artifact digests, the payload digests and the fresh-environment
provenance record. A number detached from that binding is not a result of this
campaign; it is a number.
