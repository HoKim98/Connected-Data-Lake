# S3 object-store throughput — analysis

There is no data to interpret. [`RESULTS.md`](RESULTS.md) is empty of
measurements because no run of this benchmark is recorded in this directory.

## What a completed run would establish

**A same-host, same-generator, same-client comparison between two S3
implementations.** Both stores are driven by the identical `warp` invocation
at the identical concurrency, over the identical object-size sweep, on the
same machine, with the same bucket name and the same random object generator.
Whatever difference appears is not a difference in load generation.

**A size sweep wide enough to separate two regimes.** Seven sizes spanning
4 KiB to 16 MiB — a factor of 4 096 — will cross the point where per-request
overhead stops dominating and payload movement takes over. A single object
size cannot distinguish a fast request path from a fast data path; this sweep
can.

**Per-cell isolation.** The store is started, the bucket emptied, the page
cache flushed with `sync`, the cell run, the bucket emptied again and the
store stopped — every cell. State does not accumulate across cells, which is
the usual way object-store benchmarks drift.

**Repeat stability, if the epochs are run.** 100 epochs of the same 28 cells
would give a spread per cell rather than a point, which is the difference
between a benchmark and an anecdote.

## What a completed run would *not* establish

**Nothing without the `warp` and store versions recorded.** Both are load-
bearing and neither is pinned by the script. Two runs on different `minio`
builds are not comparable.

**Nothing about multipart.** `--disable-multipart` is passed on every cell, so
the 4 MiB and 16 MiB points exercise single-part transfers only. That is a
deliberate simplification and it excludes the path most large-object clients
actually take.

**Nothing about a shared or contended host.** Every `warp` invocation is
pinned with `numactl -N 0`, and the store under test runs on the same machine.
Client and server therefore compete for the same node's cores and memory
bandwidth. This measures a co-located configuration, which is a legitimate
configuration but not a client/server one, and the pinning does not separate
the two workloads.

**Nothing about durability or correctness.** `warp` measures throughput.
`--noclear` and the surrounding bucket cleanup mean object state is not
verified between cells beyond what the generator and the store agree on.

**Nothing from a partial run.** The script's own time estimate makes the full
matrix a multi-day commitment. A truncated run leaves a partial final epoch,
and a per-cell table assembled across unequal epochs would weight some cells
more than others.

## Why no run is recorded here

Three independent reasons, each sufficient:

- **Wall time.** 100 epochs × 28 cells × 60 s, plus per-cell store startup,
  bucket cleanup and sleeps. The script prints its own estimate before
  starting; it runs into days.
- **Host exclusivity.** The script calls `killall minio` and
  `killall wasm-direct` between cells and deletes `./data/objects`. It
  requires a machine on which destroying those processes and that directory is
  acceptable.
- **External tooling.** `warp`, `s3cmd`, `minio`, `jq`, `numactl` and
  `killall` must all be present, and the host must have a routable default
  interface for the address derivation to work.

## The honest current position

The harness exists and its entry point is one script. No measurement from it
exists here. Nothing in this directory should be cited as evidence about
either object store until `data/raw/` contains `warp` JSON documents from a
completed run, alongside the `warp` and store versions that produced them.
