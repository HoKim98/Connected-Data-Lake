# Parquet input for the join/update example

This adapter reads caller-selected Parquet files and projects the named key and
value columns into `placement-cost`'s input format. It performs no timing and
creates no benchmark data. Run it before a registered experiment; record its
source files, selected columns, input row counts and emitted scales with that
experiment's input. Performance execution continues through `wasm-direct bench`.

```sh
cargo run --offline --profile profile -p placement-cost-parquet-runner -- \
  --left lineitem.parquet --left-key l_orderkey --left-value l_extendedprice \
  --right orders.parquet --right-key o_orderkey --right-value o_shippriority \
  --output /mnt/build/landscape/work/selected-relations.pcd
```

The column names in this command are an interface example, not a claim that
these files exist or that this particular query has been measured. `--left`
and `--right` repeat for multiple files; their order defines positional row
identities independently for each relation. Use the same supplied ordering
across all compared paths. No file may occur twice within one relation.

Keys support signed integers, unsigned integers fitting in a signed 64-bit
integer, and integral decimals. Negative signed keys retain equality through
a bijective internal label conversion. NULL keys remain NULL. Values support
these integer types and decimal coefficients fitting in a signed 64-bit
integer. Decimal values retain their exact coefficient; the printed scale
defines the value as coefficient × 10^(-scale). A joined product uses the sum
of both input scales. NULL values and unsupported types produce an error.
Decimal scales must agree across files within each relation. Product overflow
is checked by the existing join engine.

The output is published after complete parsing and file synchronization, with
no replacement of an existing output. Failed publication retains a pending
file. This adapter emits rows directly from Arrow batches of at most 8,192 rows,
using a 64 KiB output buffer. It does not accumulate relations or encoded
snapshots and imposes no 512 MiB output bound. Parquet decoder allocations
and file metadata remain outside these batch limits; this is not a fixed
process-memory guarantee. Large outputs use the separate spill join reader;
the live durable index retains its own memory and snapshot-size limits.

Functional tests write actual Parquet files in the system temporary directory
(or the directory specified by `PLACEMENT_TEST_ROOT`):

```sh
cargo test --offline -p placement-cost-parquet-runner
```
