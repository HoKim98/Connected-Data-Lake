# Lakehouse Q6 — analysis

There is no timing data to interpret. [`RESULTS.md`](RESULTS.md) is empty of
measurements because the one run attempted here did not complete.

This file states what that failure does and does not mean, then what a
completed run would and would not establish.

## What a completed run would establish

**That the same unchanged guest source runs a real analytical query under two
engines and returns the identical, independently known answer.** The oracle
`123304268884637` is a property of the dataset, not of either engine. Both
runners check every timed invocation against it and against their own first
invocation, so a run that completes has already proved result parity — that
part of the claim needs no interpretation at all.

The workload is also, unlike a microbenchmark, genuinely substantial: 50
SF100 `lineitem` Parquet files, decoded through `arrow` and `parquet` inside
the guest, with one `Poll` decoding a whole column chunk. Whatever the timings
say, they say it about work that resembles a real query rather than a loop.

**A two-sided engine comparison, if both orders are run.** Running
PolyASM-then-Wasmtime and Wasmtime-then-PolyASM on the same CPU distinguishes
an engine effect from a position effect. A result that holds in both orders is
much harder to attribute to page-cache warmth, which is the dominant
confounder for a file-scanning workload.

## What a completed run would *not* establish

**Nothing about steady-state query throughput.** The runner times whole
invocations of a guest over a fixed file set. With the default shape — 2
warmups and 5 samples — the measurement is a small-sample latency
distribution, not a throughput figure, and there is no concurrency dimension
at all.

**Nothing that separates the engine from the I/O.** The timed region includes
reading 50 Parquet files through the eDMA backend. Unless page-cache state is
controlled, the first cell measured pays cold reads that later cells do not.
Two warmups help; they do not make the comparison I/O-neutral, and the
`--io-uring-capacity` setting is part of the measured configuration rather
than a neutral constant.

**Nothing about a fair guest build, in the attempt that was made.** The guest
in the 2026-08-25 attempt was a dev-profile module — built as a functional
input rather than as a measurement host — which is precisely why the PolyASM
runner has to grant it an enlarged budget (`call_depth` 4 096,
`fuel` 100 000 000) to let one `Poll` decode a column chunk through uninlined
code. A comparison between an optimized engine executing a dev-profile guest
and a different engine executing the same dev-profile guest is fair between
the *engines*, but the absolute numbers say nothing about what an optimized
guest would do. The reproduction script in [`README.md`](README.md) now builds
the guest with `--profile production`, matching both runners; that build was
verified to succeed on 2026-08-25 but the campaign was not re-attempted, so
nothing here describes a production-profile guest's behaviour at run time.

**Nothing about scale.** One scale factor, one file count, one depth. The
oracle is tied to SF100; changing the scale factor invalidates it and requires
recomputation.

**Nothing about the wider paper artifacts.** This directory covers the runner
benchmark only. The lakehouse crate also carries a registered capture-analysis
executable and an independent second-analyst reproducer, both of which consume
an immutable evidence tree from a separate campaign. That evidence tree is not
present in this repository, so those two programs cannot be run here and their
outputs are not part of this benchmark.

## What the failed attempt of 2026-08-25 does and does not mean

The attempt is recorded in `data/raw/`. The guest was built by the
bootstrapped toolchain for the PolyASM target on the **dev** profile, the
runner was built `--profile production` with the PolyASM engine, the dataset
was the required 50 Parquet files, and the arguments were the ones in
[`README.md`](README.md). Execution reached bootstrap and then trapped:

```text
POLYASM_WORK_TRAP workload=q6 trap=PolyASM Trap in function 12830 at instruction 3538701
POLYASM_WORK_REJECT workload=q6 stage=bootstrap-execute
POLYASM_WORK_REJECT workload=q6 stage=bootstrap
```

**What it does mean.** The Q6 guest, as built for that attempt, does not
execute to completion under the PolyASM engine on this host with these
limits. That is a
fact about this configuration, and it is the reason the results table is
empty. It also means the runner behaved correctly: it aborted rather than
reporting a partial or wrong figure, and it named the trapping function and
instruction rather than failing opaquely.

**What it does not mean.** It is not evidence that the engine cannot execute
this workload in general. The failure is at instruction 3 538 701 of function
12 830 — deep inside a dev-profile guest carrying `arrow` and `parquet`, whose
uninlined decode path is exactly why the runner grants an enlarged budget in
the first place. A trap at that depth is consistent with several unrelated
causes: an exhausted budget, an unimplemented operation on the decode path, or
a genuine defect. This transcript alone does not distinguish them, and this
directory does not speculate.

**The Wasmtime arm was deliberately not attempted.** A timing from one engine
is not a comparison, and the arm that failed is the one under test. Running
only Wasmtime would have produced a number with nothing to compare it to,
which is worse than no number.

## Why no completed run is recorded here

The dataset precondition is exact and unusual: a directory holding **exactly**
50 `*.parquet` files of TPC-H SF100 `lineitem`, whose query-6 answer is
`123304268884637`. The guest must additionally be built by the bootstrapped
`polyasm-stage1` toolchain for the `polyasm-unknown-unknown` target, and its
file name must be exactly `indis26_lakehouse_q6_guest.poly` or the PolyASM
runner rejects it. Two separate optimized runner builds are needed, one per
engine, because the crate refuses to compile with both engines or neither.

None of these can be approximated. A run against a different file count or a
different scale factor is not this benchmark, and a run whose result differs
from the oracle aborts rather than reporting.

## The honest current position

The harness exists, the commands are exact, and they were run. The measurement
does not exist because the run did not complete. Nothing in this directory
should be cited as evidence about Q6 performance, or about either engine,
until `data/raw/` contains runner transcripts from a completed run — and the
failed attempt should not be cited as evidence *against* the engine either,
for the reasons given above.
