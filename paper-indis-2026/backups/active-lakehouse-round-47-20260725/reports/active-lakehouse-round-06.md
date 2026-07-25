# Active Lakehouse Campaign — Round 06

Round 06 closed at `2026-07-24T14:48:35Z` after `2102.92 s` of conservatively
continuous combined coding, deployment, and experiment-control work, below the
independent `3600 s` limit.

The deferred r05 materialization was collected once and admitted: one Iceberg
v2 snapshot references 50 Parquet files and 600037902 rows. The first runtime
attempt was rejected before readiness because Result Return could not
initialize under its inherited syscall profile. A container-local correction
was applied only to Result Return, and the read-only runtime then became Ready
on the exact A100.

A source audit found that the measured client required a frozen oracle but no
tool could generate it. An explicit non-measured `oracle` phase was added only
under `contrib/`; normal evidence remains restricted to `warmup` and `timed`.
Formatting, all-target compilation, and eighteen focused tests passed. Fresh
r06 client and storage images were loaded only on the exact Control Plane and
A100 nodes, then both disposable pods were recreated after strict server-side
dry runs and live-UID guards.

The final client is `10.48.27.223` on `eth0` ifindex 292 with no volume. The
final runtime is `10.48.87.115`, and only it mounts `iceberg-q6-sf100-r05`,
read-only. Both are Ready with zero restarts. The host route remains on the
100-Gbit/s `master` interface, no Service exists, and the oracle verified both
direct peer identities.

The non-measured oracle admitted 50 sorted planned files, 1,300 ordered input
ranges, schema and partition-specification IDs zero, and exact equality of the
DataFusion and Result Return signed scale-four scalar. It produced no warm-up,
timed record, or manuscript performance result.

`evidence/final/FROZEN-CONFIG.json` was published at
`2026-07-24T14:45:47Z`, with client-node monotonic time
`21721813080000000` and SHA-256
`eb5ab99b359db3703ab4b532574bf9dbe115eaefc13647d1aa5254653e22d3c0`.
The release evidence runner admitted the frozen evidence and thirty-row run
sheet with zero existing records. Measurement continues in a new round whose
invocation evidence uses the client's monotonic clock. Final PDF review count
remains `0/8`; every milestone and TODO remains open and unchecked.
