# CXL transport experiments — results

**There are no results. No run of this suite is recorded in this directory.**

This file is deliberately empty of measurements. Any number appearing here
must come from a completed run of the commands in [`README.md`](README.md),
with the resulting `$EXP_RESULTS` tree stored under `data/raw/`.

The two-node arms in particular cannot be approximated: they require a second
physical host reachable over RoCE, and the harness refuses to run them against
placeholder configuration rather than producing a degraded number.

## What a completed run would put here

| Table | Source arm | Columns |
| --- | --- | --- |
| Intra-node statistics | `stats` | experiment, n, min, median, mean, p95, max |
| Local memory bandwidth | `localbw` | n (≥ 30), GB/s statistics |
| Validation V1–V5 | `validate` | check, outcome |
| TCP baseline | `baseline` | stream count, GB/s, remote CPU cores |
| RDMA baseline | `baseline` | operation (write/read), GB/s |
| Cross-node region transfer | `xnode scp`, `xnode rdma` | transport, return code, checksum equality |
| Emulated DSM | `emu tcp`, `emu rdma` | transport, µs per 4 KiB page, checksum equality |

## Why the tables are not filled from elsewhere

Bandwidth and per-page-latency figures are properties of a specific fabric, a
specific NIC, a specific GID index and a specific pair of hosts. A figure
quoted without the `dist/` logs that produced it — including
`perftest_provenance.log`, which records which `ib_*_bw` binary actually ran on
each end — cannot be attributed to a configuration, and a `perftest` version
mismatch is precisely the failure mode that produces plausible-looking wrong
numbers.
