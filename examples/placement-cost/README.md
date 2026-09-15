# Placement costs: joins and changing relations

This example extends the scalar-only interface inspected in
`contrib/indis26-lakehouse-q6/guest/src/lib.rs`. It does not modify that service.
The initial implementation is a native wasm-direct guest and a TCP source on
one host. Generated relational fixtures are explicit; these results do not
measure a deployed Iceberg/S3 lakehouse, a 23 GB dataset, or PolyASM execution.

The portable `guest/src/engine.rs` supports an integer equijoin, duplicate-key
fanout, SQL-style NULL nonmatching, fixed-size row batches, and downstream
count/sum grouping. Each result row contains left ID, right ID, key, and an
exact signed product (32 bytes). Overflow is an error. A secondary index on
the right table is updated by insert, replacement, key change, and delete.
A transaction carries a monotonically increasing sequence, a pipeline counter,
and the current left-value predicate. A predicate change must advance the
pipeline counter. Exact replay of the latest committed transaction is a no-op;
conflicting replay, missing sequence, and a stale pipeline are rejected before
mutation. The preliminary transport keeps state and its journal in memory; the separate durable path below persists commits and bounds retained journal segments.

`guest/src/transport.rs` runs the following three paths against independently initialized
copies of the same relation and the same operations and conditions:

* Pull: retrieve a complete source snapshot, decode/rebuild the local indexed
  relation, join, encode/decode batches, and consume them locally.
* Offload: join at the source and return every result batch over TCP to the
  client, which decodes and consumes it. There is no scalar-only shortcut.
* Sync: bootstrap once with the full relation; on later cycles request journal
  records after the replica cursor, receive/decode/apply them, then execute the
  same local join and result consumer.

The output includes the first bootstrap as cycle 0. Every later cycle changes
left rows (including deletes and key changes), replaces a dimension row, inserts
one new left row, and every third cycle changes the predicate. Data generation
and initial source/index creation are outside per-cycle timings, but inside the
whole guest invocation. Original-source mutation/capture is timed separately;
`mutation_through_result_ns` includes its request/acknowledgement and the full
query path. `total_ns` starts after that acknowledgement and includes detection,
source response, replica decode/application, query, and final result consumption.
`source_prepare_ns_nested` is inside `sync_receive_ns`, and
`server_query_send_ns_nested` overlaps client result reception; neither is added
to the total again. `query_return_ns` is a residual phase, not an isolated kernel
time. Socket responses count framed application bytes; they are not Ethernet or
TCP/IP wire traffic. Logical result bytes are reported separately. TCP_NODELAY
is enabled; both peers have 60-second read/write limits.

Core correctness checks use an independent nested-loop oracle, including random
mutations, duplicate keys, nulls, deletes, replay, truncated frames and overflow.
The small TCP check compares every received row with that independent oracle at
each update cycle. Performance-sized runs check full group counts and sums plus
two order-sensitive internal signatures; they do not rerun a quadratic oracle.

Build and correctness (not performance experiments):

```
cargo test --offline -p placement-cost-runner
cargo build --offline -p placement-cost-runner
cargo run --offline -p placement-cost-runner -- check
# Guest build output belongs outside the source repository.
target/profile/wasm-direct build --package placement-cost-guest --features std,unwind --profile profile --artifact-dir /tmp/cdl-placement-native-new
```

Performance runs are owned by a registered managed experiment session. The only
performance entry is:

```
target/debug/placement-cost-runner bench WASM_DIRECT GUEST_SO LANDSCAPE_OUTPUT_DIR --oneshot
```

The child invokes `wasm-direct bench`, never a standalone timing substitute.
`PLACEMENT_LEFT`, `PLACEMENT_RIGHT`, `PLACEMENT_KEYS`, `PLACEMENT_CHANGED`,
`PLACEMENT_CYCLES`, and `PLACEMENT_BATCH` configure the fixture. `PLACEMENT_ORDER`
permutes `pull,offload,sync`. Each invocation creates a fresh output file and
preserves actual failures. Repetition and uncertainty are properties of the
registered protocol; a single cycle is not an independent confidence estimate.

Outstanding in the preliminary path: actual deployed lakehouse transport and portable guest I/O. The later durable and spill paths below add persistence, bounded retained journal, and disk joins. Pipeline handling currently covers predicate changes, not arbitrary schema
or operator replacement. Only the existing manuscript owner can edit the paper.

## Durable source and supplied input adapters

`guest/src/files.rs`, `guest/src/durable.rs`, and `guest/src/service.rs` now add a separate durable path.
The native preliminary measurement above predates this path and does not measure
its fsync, storage, or recovery costs.

Relation TSV inputs contain `id`, `key` (or `NULL`), and signed integer `value`.
Duplicate row identities and malformed records are errors. Delta TSV contains
`upsert<TAB>left|right<TAB>id<TAB>key|NULL<TAB>value`, or
`delete<TAB>left|right<TAB>id`. The caller supplies actual relation values and
transaction/predicate settings; the adapter does not infer an Iceberg schema.

The runner also accepts `import-tsv`, `make-delta`, `init-store`, `apply-delta`,
`query-store`, `serve-store`, `push-delta`, `sync-store`, and `query-source`.
Incorrect argument lists return each command's usage. Output files use exclusive
creation, so existing data are not silently overwritten. These commands provide
implementation and correctness operations; they publish no performance timings.

A durable store holds an initial snapshot and individual committed transactions.
The writer uses a kernel file lock. A commit validates metadata before writing,
synchronizes a new segment, publishes it without replacing an existing segment,
and synchronizes the parent directory before acknowledging the in-memory apply.
Replay restores the exact row/index/predicate state. Sequence gaps and corrupt
committed bytes fail recovery and remain on disk. Unpublished pending files
remain available for diagnosis. An uncertain failed commit requires reopening
the store before further use. The record checksum detects accidental corruption;
it is not an authenticated transport or tamper-proof claim.

`serve-store STORE_DIR ADDRESS` exposes committed snapshots, delta capture,
subsequent deltas and multirow queries over TCP. `push-delta` commits caller data
at that source. `sync-store` bootstraps a durable replica once and subsequently
applies only later committed segments, including predicate transitions.
`query-source` verifies a final row-count trailer. The source serializes requests
so each response observes one committed state. The regression test exercises
bootstrap, source update, duplicate push, replica reopen, pipeline changes,
remote multirow results, and durable restart at both ends.

This transport has no authentication and is intended for an isolated experiment
network. Bounded retention and a separate disk join are described below. The current source index and snapshot decoding still require memory
proportional to the relations. There is no deployed original COST lakehouse test:
the inspected namespace currently has no pods, services, or PVCs. Preparing a
new data deployment must retain that missing-state observation and distinguish
it from original COST experiments and their budgets.

## Bounded retention, spill join and durable measurement entry

The durable source/replica now retains at most a configured number and total
encoded bytes of committed delta segments. Defaults are 64 segments and 64 MiB;
a single transaction larger than the byte budget fails before publication.
Compaction synchronizes and atomically replaces the snapshot before pruning old
segments. The last transaction remains for exact replay after reopening. A
current replica can fetch that last transaction; an expired cursor receives a
replacement snapshot. Recovery completes interrupted pruning and leaves failed
pending files untouched. Pending diagnosis files are outside this committed-log
budget. Snapshot encoding and the live indexed store still require memory
proportional to the relations and retain the 512 MiB encoded snapshot limit.

`guest/src/spill.rs` provides a separate file join with an explicit operator-buffer budget.
It streams an ordered PCD1 snapshot into 16 disk hash partitions, sorts bounded
right-side chunks in place, and probes each chunk using a streamed left
partition. Duplicate-key fanout larger than memory causes extra probe passes;
no full join result is retained. NULL keys do not match. Strictly increasing
row identities within each input table are required and checked. The Parquet
adapter's ordinal identities meet this contract. Its existing in-memory export
limit remains a separate input preparation limitation. The spill snapshot reader
itself has no 512 MiB snapshot limit. The configured bound covers row and I/O
buffers, not total process RSS, allocator overhead, kernel page cache or a
caller's consumer allocations. Input/output partitions and failed output bytes
remain in the caller's new scratch directory.

```
target/debug/placement-cost-runner spill-join INPUT.pcd NEW_SCRATCH OUTPUT.rows 1048576 1024
target/debug/placement-cost-runner check-durable /tmp/cdl-placement-results-new
```

`bench-durable WASM_DIRECT GUEST_SO LANDSCAPE_OUTPUT_DIR --oneshot` selects the
native `placement::durable-join-update` wasm-direct bench entry. Each strategy
starts from an independently initialized identical durable source. Pull persists
each fetched snapshot; offload streams every result; sync persists bootstrap and
subsequent transactions while retaining its open replica. Source mutations use
the same transactions across all paths. Configured retention/compaction costs
occur inside the source commit acknowledgement and replica synchronization.
`PLACEMENT_RETAIN_SEGMENTS` and `PLACEMENT_RETAIN_BYTES` set the budgets. Existing
fixture dimensions and strategy order variables apply. `PLACEMENT_SNAPSHOT` and
comma-separated `PLACEMENT_DELTAS` supply real projected inputs instead of the
fixture; the number of transaction files must equal `PLACEMENT_CYCLES`.

The elapsed boundary starts before encoding/pushing the source transaction and
ends after the final result consumer. Source commit time is nested in mutation
roundtrip; transfer/decode/persistence remain combined in synchronization time.
TCP request and response counters include successful framed control messages
and acknowledgements, excluding TCP/IP overhead. Initial source preparation,
reference answers, final restart validation, and per-observation log fsync are
outside each observation. All are inside the complete guest invocation. Raw
observations are appended after each cycle; failure status preserves completed
observations. Native guest results still describe a single host, generated
integer relations unless explicitly supplied, and a memory-resident live index.
They do not establish a deployed lakehouse result or external-memory durability.

## Supplied Parquet correctness and native spill entry

The existing Parquet adapter was exercised on independently generated TPC-H
SF=0.01 lineitem/orders files (60,175 and 15,000 rows). The selected columns are
l_orderkey/l_extendedprice and o_orderkey/o_totalprice. Exact decimal
coefficients each have scale 2, so the product has scale 4. This join projection
is a diagnostic workload, not a named standard TPC-H query. Every spill result
row matched independent DuckDB SQL, including physical row IDs.

The same supplied projection was tested through durable source/replica TCP with
three explicit batches of updates, inserts, deletes, key changes and predicate
transitions. Local and remote results matched every independent SQL row at all
four states (60,175; 60,175; 60,174; 60,173 rows); both stores matched after
reopening. The SQL and comparison programs live in this example.

A separate native `bench-spill` entry accepts PLACEMENT_SNAPSHOT,
PLACEMENT_OPERATOR_BYTES, PLACEMENT_BATCH, PLACEMENT_EXPECT_ROWS and
PLACEMENT_EXPECT_SUM. The last two values must come from an independent input
query. It times file reading, partition creation/synchronization, chunked join
and streaming result consumption together; it preserves actual result/failure
files. This is an operator-cost path, not a remote pull/offload/sync comparison.
Input preparation uses `cargo run -p placement-cost-runner -- prepare-tpch SCALE NEW_OUTPUT_DIRECTORY` without publishing timings; actual
performance collection remains the registered wasm-direct bench path.

## Streaming snapshot merge foundation

`apply-streaming-snapshot INPUT.pcd DELTA.pcd NEW_OUTPUT.pcd MAX_CHANGES`
merges a bounded transaction into an ordered file snapshot with two 64 KiB
I/O buffers and an index of only the transaction's final per-row changes. The
base relation is never loaded. The CLI caps encoded transactions at 16 MiB and
checks the supplied change-count budget. It preserves insert/delete/replacement
order, key and NULL changes, sequence continuity and predicate transitions.
Output publication is exclusive and synchronized; failed pending files remain.
It writes the new row count after streaming and has no 512 MiB base-input cap.

Nineteen durable/input/spill/merge tests pass. Three streaming merges over
the supplied Parquet projection produce bytes identical to the committed source
state already checked against every independent SQL result row. This is an
implementation foundation, not a replacement for the current live source's
memory-resident Store. Wiring streaming snapshots and disk joins into that
service, preserving replay/recovery and measuring their maintenance costs,
remains the original owner's next substantive task. Neither frozen measurement
binary was replaced when adding this later code.

## Integrated live disk source and replica

`guest/src/disk_store.rs` and `disk_guest/src/service.rs` connect the streaming merge and partitioned
join to a live source and replica. Sorted snapshot rows stay on disk; bootstrap,
full pull and expired-cursor recovery send 64 KiB chunks and stage the received
file before publication. Transactions are limited to 16 MiB and 500,000 changes.
The journal publishes before snapshot merge; acknowledgement follows the merged
snapshot's atomic replacement and directory synchronization. Recovery replays
published transactions that the snapshot has not reached. Four journal segments
and 16 MiB are retained in the measured configuration. Exact latest-transaction
replay is a no-op when that transaction is retained; conflicting or unverifiable
replay is rejected. Full replica replacement starts a new journal epoch.

Each committed transaction currently reads and rewrites the entire projected
snapshot through bounded buffers. Differential network transfer therefore does
not imply update-proportional local storage work. Source, replica and returned
rows use the same integer join and predicate semantics. Successful disk-query
partitions are removed; interrupted or failed pending files remain. These files
are excluded from the committed-journal budget. The protocol is intended for an
isolated experiment network and provides no authentication.

The existing runner accepts `init-disk DIR INPUT.pcd`, `serve-disk DIR ADDRESS`,
`push-disk ADDRESS DELTA.pcd`, and `sync-disk EXISTING_REPLICA_DIR ADDRESS`.
A new replica must first receive a full bootstrap, even when the source cursor
is zero. The standalone functional client provides that operation and bounded
row export:

```
cargo build --offline -p placement-cost-runner --bin placement-cost-disk-client
target/debug/placement-cost-disk-client bootstrap ADDRESS NEW_ROOT
target/debug/placement-cost-disk-client refresh ADDRESS EXISTING_STORE_DIR
target/debug/placement-cost-disk-client local STORE_DIR 8388608 1024 NEW_ROWS.csv
target/debug/placement-cost-disk-client remote ADDRESS 8388608 1024 NEW_ROWS.csv
```

The client places its replica under `NEW_ROOT/store`; subsequent `sync-disk`
uses that directory. Failed bootstrap files remain for diagnosis; `refresh`
retries full transfer into that same store. Functional commands emit no timings.
The 26-test suite covers journal recovery, retention, interrupted installation,
replay, expired cursors, and exact local/remote rows. The supplied Parquet check
compares every row with independent SQL across bootstrap and three changes.
`runner/src/disk_large_check.rs` additionally verifies a generated 546,000,062-byte snapshot
through the live source, replica and both query placements. That NULL-heavy
regression checks the removed frame-size ceiling and is not a performance result.

The registered integrated performance entry is `bench-disk` in the example
runner, which invokes native `wasm-direct bench` export `placement/disk-join-update`.
The frozen registration specifies all inputs and binary references. Its consumer
counts rows, accumulates exact products, and groups by join key. The downstream
group map is in memory and can grow with the number of groups; the 8 MiB operator
budget does not cover that map, protocol buffers, runtime or total RSS. The
measurement includes source commit, cursor request, transfer and persistent
application, partitioned query, result encoding/decoding and complete consumer.
Input/reference preparation, initial store creation, final reopen verification
and observation-log synchronization are outside each observation. Shared-host
TCP and storage/cache effects remain part of this experiment's conditions.

## SQL and input preparation

The reference queries are under `sql/`: `reference-tpch-sf1.sql`,
`reference-disk-sf1.sql`, `validate-parquet.sql`, and `validate-updates.sql`.

Build the Rust Parquet adapter and run input preparation from the Rust runner:

```sh
cargo build -p placement-cost-runner -p placement-cost-parquet-runner
cargo run -p placement-cost-runner -- prepare-tpch 0.01 /tmp/cdl-tpch-new
```

`tpchgen-cli` is resolved through PATH. Optional fourth and fifth arguments
select the generator and Parquet runner executable paths. By default the
adapter is located beside the running placement runner. Generation and import
logs are stored in the new output directory; failed subprocesses return an
error and existing directories are never replaced. This command prepares data;
performance execution remains `wasm-direct bench`.
