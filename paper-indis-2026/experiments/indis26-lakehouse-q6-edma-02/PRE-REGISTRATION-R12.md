# PRE-REGISTRATION — Campaign r12: the single core scenario (registered 2026-07-26T14:20Z, before any r12 byte moves)

## The one scenario

Peak joint use of the network-connected Connected Data Lake. One storage node
serves the lake — the immutable Iceberg/Parquet line-item table behind a
read-only S3 gateway, with the Dev-supplied Query 6 WebAssembly storage
application executing over eDMA and Result Return carrying the scalar. The
lake is in joint use at its peak: collaborators' bulk dataset consumption
holds the storage host's 100-gigabit fabric egress at the line-rate ceiling.
While that peak holds, an analyst runs a paired query session against the
shared table. Everything the paper claims is decided inside this scenario.

## The only core claim, and its hypothesis

Claim: the Connected Data Lake is practical — data operation offloading
raises the efficiency of the connected, jointly used lake in real use.

Hypothesis H, registered before measurement: under the held peak, offloading
(C-wasm-edma) versus compute-pulls-data (A-compute-pulls-data), evaluated
relatively on exactly three responses —
1. bandwidth: bidirectional client-link bytes per query,
2. latency: median per-query response time from record start to scalar
   arrival at the client,
3. total elapsed time: the sum of the six timed records per arm —
is strictly superior on at least two responses and equal-or-superior on the
remaining one. "Strictly superior" is at least five percent better; "equal"
is within five percent. If H fails on any response, the failure is reported
as measured; nothing is reframed.

## Mandatory load and resource conditions (all gates; any miss voids the cell)

- Line-rate ceiling (mandatory): median storage-host fabric egress across the
  record window at least 11.25 GB/s (90 percent of the 100-gigabit line
  rate), held by the composed background load:
  a. service-path share: 24 unlimited gateway pull streams from the load
     host through the measurement gateway — collaborators' bulk consumption
     through the lake's own service path — holding at least 85 percent of
     the measured ~6.3 GB/s service ceiling;
  b. line-rate filler: host-namespace zero-copy bulk replication from the
     storage host to the load host raising total egress to the ceiling.
  Both sources are declared to the storage-side observer; any undeclared
  peer still refuses the record.
- Resource maximization (measured and reported, sampled every two seconds):
  fabric egress at the ceiling; the gateway container at its service
  ceiling; the 32-processor WebAssembly container executing the offloaded
  operations; the analytical client at its full ten processors during pull
  execution. Utilization curves are published with the cell.
- Pre-freeze ramp: the composed load is ramped and held for at least sixty
  seconds before the freeze, and the achieved median egress is recorded in
  the frozen seeds. If the ramp cannot reach the gate, the cell does not
  freeze.

## Schedule

Twelve records in six paired cycles on the loaded-cell sheet shape
(A/C alternation, tier token "loaded", storage-v2 as the server, one
unrecorded same-path warm-up before each record, fresh client process per
record), executed under the held peak, with the registered evidence
pipeline: opening gate, oracle on the live path, frozen configuration,
invocation round, per-record client flow guards (peers: the S3 endpoint
only for A; planning, result-return, and peer-observation endpoints for C),
storage-side observer attestation with the declared load sources, and
contiguous in-pod validation.

## Analysis and binding

The dual analysis (Rust binary and independent Python reproducer,
byte-identical canonical output) computes the three registered responses,
the three relative verdicts, and the H verdict, plus the load and
utilization gate checks from the host samplers over the exact record
window. The r11 admitted cells (idle fabric, 1 Gbit/s, 250 Mbit/s,
100 Mbit/s, synchronization decomposition) bind only as subordinate
supporting analyses of the same claim: the advantage is not an artifact of
an idle fabric, survives every wide-area share, and yields the
synchronization crossover as the operator boundary. No supporting analysis
may dilute the single claim; the manuscript's structure is claim,
hypothesis, scenario design, analysis, in one line.

## Void conditions

Missing any mandatory gate (line-rate median, service share, declared-peer
exclusivity, utilization reporting), any substitution of the scenario by an
aggregate of other cells, or any reframing of a failed response voids the
cell: it is re-planned from the start, never patched after the fact.
