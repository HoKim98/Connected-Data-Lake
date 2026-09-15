# Online placement of changing join inputs

This example compares data transfer for repeated joins over changing relations.
`guest/src/` contains the query workload and placement policy. `runner/src/`
invokes the native guest through `wasm-direct bench`. The durable disk source,
replica, framed TCP transport, and partitioned join come from the sibling
`placement-cost/guest/src/` modules.

## Inputs and comparisons

The main protocol uses 20,000 left rows and 2,000 uniquely keyed right rows,
24 committed query states, and three process repetitions. Left values range
from 1 to 100. Every 31st initial left key is NULL. The join returns the exact
integer product of the left value and right value. Source and client share a
host and storage. Each query commits a new sequence and predicate version.
The source and replica persist commits with file and directory synchronization.

Five scenarios use minimum left values of 91 (sparse), 0 (dense), alternating
91/0, six-query blocks 91/0/101/0 (burst), and sparse queries with one quarter
of left rows replaced per query (churn). Other scenarios replace one row.
Every source starts from an identical snapshot. Each successful query consumes
all result batches of at most 1,024 rows. The join's operator buffer budget is
1 MiB; runtime, transport, and validation arrays use additional memory.

Five policies execute the same states:

* `pull` transfers the complete snapshot for every query.
* `offload` returns all joined rows from the source.
* `sync` bootstraps once and refreshes the replica before each local query.
* `myopic` compares predicted remote-result bytes with the current refresh cost.
* `credit` also accumulates remote-result bytes above one-update refresh cost;
  it bootstraps when accumulated credit covers the initial copy.

The two online policies predict result bytes from the most recent completed
query with the same predicate. An unseen predicate starts with zero predicted
bytes. They use the committed sequence, local cursor, encoded transaction sizes,
initial snapshot size, and declared four-segment retention. A cursor older than
retention incurs a full copy. Credit is a rent-or-buy baseline for investigating
state costs. Cache acquisition and rent-or-buy policies have prior literature.

The timing interval starts before policy calculation and transaction encoding
and ends after complete validated result consumption and query scratch cleanup.
Fixture construction, independent expected-row construction, initial source
creation, observation-file synchronization, and final recovery checks are
outside the interval. Query phase includes replica synchronization where used.
Traffic counts request and response application frames at the client. Physical
link bytes and network latency require a separate deployment experiment.

Every returned row is checked against an independent formula for the fixture's
unique right key. Validation checks left identity, right identity, key, product,
duplicate results, total row count, and exact sum. Final source and replica
metadata must survive reopening. The runner preserves failures and stops on a
failed child. Policy order rotates by repetition.

## Execution

Set `CDL_TARGET` to an existing Cargo cache outside the source tree, and `OUTPUT`
to an existing artifact parent outside the source tree. Build commands run from
the repository root. Each measured output directory must be new.

```sh
rustc --edition 2024 --test examples/placement-online/guest/src/policy.rs -o "$OUTPUT/policy-tests"
"$OUTPUT/policy-tests"
rustc --edition 2024 examples/placement-online/runner/src/main.rs -o "$OUTPUT/placement-online-runner"
CARGO_TARGET_DIR="$CDL_TARGET" "$CDL_TARGET/profile/wasm-direct" build \
  --package placement-online-guest --features std,unwind --profile profile \
  --artifact-dir "$OUTPUT/native"
ONLINE_ROWS=20000 ONLINE_QUERIES=24 ONLINE_REPETITIONS=3 \
  "$OUTPUT/placement-online-runner" bench "$CDL_TARGET/profile/wasm-direct" \
  "$OUTPUT/native/libplacement_online_guest.so" "$OUTPUT/measurements"
```

`observations.csv` preserves per-query predictions, chosen path, source and
replica cursors, credit, elapsed time, phase times, frame bytes, and exact
result checks. Process stdout, stderr, exit status, and workload status remain
beside the raw output. Results are interpreted at the complete sequence level;
queries within a sequence share state.
