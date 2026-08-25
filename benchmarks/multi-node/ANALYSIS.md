# Analysis

Read `RESULTS.md` first; every figure quoted here comes from its tables.

## The result in one line

Answering TPC-H query 6 by shipping the query to the data moved **17 KB** across
the network instead of **~505–518 MB**, a reduction of roughly **30000x**, and
returned the identical answer in **2.7–3.1x less wall time**.

## Why the byte reduction is so large, and why it is not 100000x

The table on disk is 2.11 GB, but path `A-compute-pulls-data` only pulled about
0.51 GB. That gap is Parquet column pruning working as intended: query 6 touches
four columns (`l_shipdate`, `l_discount`, `l_quantity`, `l_extendedprice`) out
of sixteen, so a competent reader fetches only those column chunks. The
comparison is therefore already against a well-optimised baseline — the 30000x
is what remains *after* projection pushdown has done its work, not instead of
it.

The offload floor is ~17 KB rather than ~200 bytes because the client still
plans the query itself: it reads the Iceberg metadata, manifest and snapshot
over the same S3 endpoint before deciding what to ask for. That is the 34–40
packets on port 7070 in every offload row. The actual question-and-answer with
the compute node is the 7 packets on port 9000. In other words the residual
traffic is *metadata*, and it is bounded by the size of the table's manifest
rather than by the size of the table.

## The finding that matters more than the ratio

Compare the two clients on the offload paths:

| client | CPU | C-wasm-batch median |
|---|---|---|
| 48-core | 48 | 3618.9 ms |
| 8-core | 8 | 3627.5 ms |

A 6x difference in client CPU produced a 0.2% difference in latency. On path
`A-compute-pulls-data` the same 6x difference produced a 12.3% penalty
(9904.1 ms to 11121.1 ms) and the packet counts differ by 1.7x, because the
weaker client drains its sockets differently.

This is the substantive point. When the query executes next to the data, the
client's capability stops being a variable — the storage node does the work and
the client is reduced to a courier for a single number. That is what makes the
approach interesting for asymmetric fleets: it lets a small machine ask a
question that would otherwise require a large one, and the answer costs the same
either way.

It also means the offload latency of ~3.6 s is a property of the *storage* node
and the dataset, not of the client. It is the floor set by one 48-core machine
scanning 60M rows through a WebAssembly guest.

## The three offload variants are indistinguishable here

`B-wasm-serial` (one file request in flight), `C-wasm-batch` (eight) and
`C-wasm-edma` (eight, with an `io_uring` DMA path) land within 34 ms of each
other on both clients, well inside the run-to-run spread. Increasing request
concurrency from 1 to 8 bought nothing measurable.

The natural reading is that at this scale the guest is not bottlenecked on
request concurrency — with 10 data files and a 48-core storage node, even the
serial variant keeps enough work available. A workload with many more files than
cores, or a storage device with real queueing behaviour, is where these variants
should begin to separate. This run does not discriminate between them and should
not be cited as evidence that they are equivalent in general.

## Confidence and its limits

Supporting the numbers:

* All 40 runs returned the identical scale-4 integer `12301136360101`. The two
  routes are computing the same thing, so the latency comparison is between two
  correct answers rather than between a correct and a cheap one.
* Zero packet-capture drops across all 40 runs.
* The storage pod was byte-identical and IP-identical across every measurement;
  only the client node varied.
* Offload spreads are tight (stdev 12.6–41.7 ms on a ~3.6 s mean).

Limiting them:

* **The two paths are not measured the same way.** Timed records for
  `A-compute-pulls-data` are rejected by the runtime's endpoint-exclusivity
  check, so that row comes from the oracle invocation bracketed by `eth0`
  counters, while offload rows come from the harness's own timed records. The
  A figure covers the whole client process including a small validation
  exchange; the narrower port-7070-only window is 5758.9 ms (48-core) and
  6956.7 ms (8-core). Using those instead would put the latency ratio nearer
  1.6x rather than 2.7x. **The byte and packet comparisons are unaffected** —
  those are counter deltas and per-flow captures, not timing — so the 30000x
  stands on firmer ground than the 2.7x. The honest summary is that the traffic
  reduction is measured precisely and the speedup is measured approximately.
* **Scale factor 10, not 100.** The dataset is 60M rows / 2.1 GB. Published
  work on this workload commonly uses ten times that. A larger table would
  increase path A's transfer linearly while leaving the offload's metadata
  traffic roughly flat, so the ratio should *widen*, but that is an expectation
  and not something measured here.
* **n = 5 per cell**, single session, no interleaving between paths, and the
  network was not otherwise loaded. These are clean-room numbers.
* **One storage node.** Every conclusion about the offload floor rests on a
  single 48-core machine. Nothing here says how the floor moves with storage-side
  cores.
* The 8-core client also runs an older kernel (6.8.0) and kubelet (v1.32.2) than
  the 48-core client (6.17.0, v1.34.3). CPU count is the variable being
  discussed, but it is not the only difference between those two rows.
* **The measured binaries are not `production`-profile builds, and no build
  record was captured.** Every binary in these numbers came out of a pre-built
  container image whose Containerfile copies it from a `release` target
  directory; the Cargo workspace those host crates belong to declares no
  `production` profile, so one could not have been used. The artifacts
  extracted from the images are stripped and carry no debug sections, matching
  that workspace's `[profile.release]`. Because the storage node's scan
  dominates the offload floor and the client's Parquet reader dominates path
  A, a different optimization profile would move both arms — but not by the
  same factor, since one is a WebAssembly guest under a host engine and the
  other is native DataFusion code. Neither the 2.7–3.1x latency ratio nor the
  ~3.6 s offload floor should be assumed to survive a profile change. The byte
  and packet counts are structural and would not move.

## What would sharpen this

In rough order of value: fix or bypass the endpoint-exclusivity rejection so
path A yields ordinary timed records and both paths are measured identically;
re-run at scale factor 100 to confirm the ratio widens; add a storage node with
a different core count to separate the offload floor from this particular
machine; and give the offload variants a file count large enough that request
concurrency can matter.
