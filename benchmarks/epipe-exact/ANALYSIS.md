# ePipe exact-contract campaign — analysis

There is no data to interpret. [`RESULTS.md`](RESULTS.md) is empty of
measurements because no run of this campaign is recorded in this directory.

This file therefore does what it usefully can: it states what the campaign
would and would not establish if it completed, so that a future run is read
correctly rather than over-read.

## What a completed run would establish

**A copy-elimination claim, if and only if the control arms win the
comparison.** The `guest` arm drains a shared region in place. The `pipe` and
`tcp` arms stage the identical fold through a kernel buffer, paying a copy per
transport hop. The `window` arm folds the region with no channel at all, and
`host` removes the guest from the guest arm. The five arms are a decomposition,
not a demo: `guest` versus `pipe`/`tcp` isolates the copy, `guest` versus
`host` isolates the guest's own cost, and `guest` versus `window` isolates the
channel discipline.

With 12 blocks × 5 repetitions × 4 placement/seed cells × 2 folds, a
block-level decision rule that requires every retained block ratio to exceed
one is a strong statement — it is not a median comparison that a few
favourable blocks can carry.

**A placement-cost statement.** The `adjacent` and `fabric` placements are run
as separate cells, so the cost of crossing the topology is reported per
transport class rather than averaged away.

**A residency statement.** The auxiliary profile phase measures RSS and
cgroup-accounted memory high-water marks across three stream sizes spanning
three orders of magnitude (1 MiB, 64 MiB, 1 GiB), with contract-declared
maximum slopes of 0.1. A transport that copies would be expected to show
residency growing with stream size; one that does not copy would not. That is
an independent mechanism pointing at the same conclusion as the timing, which
is worth more than either alone.

**A negative-case surface.** Thirteen typed negative capability cases, each
with a declared rejection stage and reason, plus a positive case. This
establishes that the capability check fires on hostile input rather than being
argued from a static snapshot.

## What a completed run would *not* establish

**Nothing about the original campaign's numbers.** The harness states this
itself in its report: `historical_binary_executed: false`,
`historical_performance_identity_claimed: false`, and
`historical_performance: {"status": "blocked"}`. The original driver binaries
are not executed, because they record provenance by invoking a version-control
tool that this project does not use. What is replayed is the *semantics* of
their contracts and schedules, verified by digest. A completed run is a fresh
measurement on the current host and must never be presented as a reproduction
of an earlier one.

**Nothing about cross-node zero copy.** The transport is a shared region on
one host. A message fabric copies the payload on every access; only a
memory-semantic fabric avoids it. A completed run bounds the intra-node case
and says nothing about the inter-node case.

**Nothing that survives a changed environment.** The campaign fails rather
than reports if the fresh-environment provenance record differs between start
and end. That is a strength for a single run and a limitation across runs: two
completed runs on differently configured hosts are not comparable, and the
report carries no mechanism for making them so.

## Why no run is recorded here

The preconditions in [`README.md`](README.md) are unusually heavy for a
benchmark, and they are heavy on purpose — the campaign refuses to degrade.
Concretely, a run needs all of: `systemd-run` with memory accounting and a
`systemctl` beside it, cgroup v2 with `pids.peak`, Landlock, `strace`, distinct
producer/consumer CPU placements for the `adjacent` and `fabric` cells, six
prebuilt artifacts including a guest module compiled by the bootstrapped
toolchain, an uninterrupted process-supervision environment where the harness
can act as subreaper, and enough wall time for 2 880 primary rows at 1 GiB per
stream plus four sweep phases with 1 740-second per-cell deadlines.

Any single missing precondition aborts the campaign. That is the correct
behaviour and it is why a partial or degraded run is not worth recording: the
campaign's value is that its numbers are bound to verified contract digests,
verified artifact digests, verified payload digests and an unchanged
environment record. A number produced with any of those relaxed is not the
result this campaign defines.

## The honest current position

The harness exists, is complete, and its command line is exact. The
measurement it would produce does not exist here. Nothing in this directory
should be cited as evidence about ePipe transport performance until
`data/raw/` contains a report from a completed run.
