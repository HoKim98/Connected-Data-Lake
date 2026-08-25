# Wasm module replacement — analysis

There is no data to interpret. [`RESULTS.md`](RESULTS.md) is empty of
measurements because no run of this campaign is recorded in this directory.

This file states what the campaign would and would not establish, so a future
run is read correctly rather than over-read.

## What a completed run would establish

**Replaceability, which is the primary claim and the stronger one.** Three
guests, unchanged, each built for two targets and executed under two different
engines, with an independent output oracle checked on every one of the 144
executions. If every oracle matches, the guest is genuinely engine-agnostic at
the boundary the workloads exercise — a `u32` result for the runner workloads,
and exact response bytes for the two HTTP workloads.

That claim does not need the timings at all, and it is worth stating
separately for exactly that reason.

**A paired, order-controlled engine comparison.** Each pair times both engines
back to back, and every cell is run in both orders — nine trials with
`polyasm` first and nine with `wasmtime` first. Order alternation at the *cell*
level is weaker than alternation at the *pair* level, but it does mean a
first-position advantage cannot accrue to one engine across the campaign. A
result that holds in both orders is substantially harder to explain by
position than one measured in a single order.

**A fail-closed route authority, separate from the timings.** The route-only
check requires the PolyASM gateway to be genuinely idle between requests — at
most one main tick per 5-second interval across three intervals, under 1 %
process CPU — and requires three consecutive intervals with `syscr == 0`. That
is a statement about what the engine does when it is *not* serving, which no
throughput measurement can make. A busy-polling engine would fail it while
posting good latencies.

**Report integrity.** Duplicate JSON keys are rejected. The key set, schema
string, pair count and row count are all exact. Every `pair_id` must come from
a precomputed expected set, so a row cannot be added, dropped or relabelled
without detection. Numbers from such a report are hard to have tampered with
after the fact.

## What a completed run would *not* establish

**Nothing about either engine in general.** Two of the three workloads are
HTTP scenarios whose timing includes the request path, and the third prints or
returns a scalar. Engine execution is a fraction of each. The comparison is
between two *deployments*, not two interpreters.

**Nothing without the profile stated.** The script's first argument selects the
Cargo profile, and `dev`/`test`/`bench`/`production` produce materially
different binaries. A completed run's numbers are meaningless unless the
profile is recorded beside them; a `production` run and a `dev` run are not
comparable.

**Nothing that transfers off a passwordless-`sudo`, UID-1001 host.** The
campaign runs its hosts under `/usr/bin/sudo -n --` and asserts a specific
controller UID. Whatever privilege that grants is part of the measured
configuration.

**Nine trials is few.** Nine samples per cell per order supports a median and
a sign test on paired deltas. It does not support a confidence interval worth
quoting, and it is fragile to a single scheduling excursion — which is exactly
what a busy host produces.

## Why no run is recorded here

The preconditions in [`README.md`](README.md) are environmental rather than
optional: passwordless `sudo`, a specific controller UID, the bootstrapped
PolyASM toolchain resolvable through `rustc +polyasm-stage1 --print sysroot`
with a canonical non-symlinked sysroot, the `wasm32-unknown-unknown` target,
inspectable eBPF program types, and six separate build target directories.

The campaign refuses to degrade when any of these is missing — it exits rather
than reporting a partial matrix. That is correct, and it is why a partial run
is not recorded here: a report with fewer than 72 pairs or 144 rows fails its
own verification and is not a result.

## The honest current position

The harness exists and its entry point is exact. The measurement does not
exist here. Nothing in this directory should be cited as evidence about either
engine, or about replaceability, until `data/raw/` contains a verified report
from a completed run.
