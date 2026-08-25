# ePipe campaign drivers — analysis

There is no data to interpret. [`RESULTS.md`](RESULTS.md) is empty of
measurements because no run of the three drivers is recorded in this
directory.

## Why no run is recorded here

The reason is specific and is a property of the drivers, not of the hardware.

**The primary and capability drivers stamp provenance by invoking `git`.** The
primary driver defaults its provenance tool to a `git` binary resolved from
`PATH`; the capability driver invokes it as well. Running them therefore
requires a version-control binary and a working copy for it to query. Under
the constraints this directory was produced under, that tool was not available
to be invoked, so the drivers could not be executed and no campaign output
exists to record.

This is worth stating precisely because it is easy to misread. The drivers are
not broken, and the measurement is not impossible — it needs an environment in
which the provenance step can run. Nothing about the transport, the arms or
the analysis is blocked; the blocker is at the provenance boundary.

The auxiliary driver does not invoke that tool, but a campaign consisting of
the auxiliary phases alone is not the comparison these drivers exist to make:
the primary five-arm contrast is where the copy-cost result lives, and the
auxiliary phases are supporting evidence around it. Recording the supporting
half without the load-bearing half would be misleading, so nothing is
recorded.

## What a completed run would establish

**A copy-cost decomposition rather than a single comparison.** Five arms are
not a demo. `guest` versus `pipe` and `tcp` isolates the per-hop payload copy
those staging transports pay. `guest` versus `host` isolates the guest's own
execution cost, with the transport held constant. `guest` versus `window`
isolates the channel discipline, with the fold held constant. Each contrast
answers a different objection.

**Two folds as an internal control.** Running every cell with both FNV and
CRC32C separates a transport effect from a fold-cost effect. A result that
appears under one fold and not the other is a fold artefact; one that appears
under both is not.

**A schedule that can be audited after the fact.** The driver writes
`epipe_primary_schedule.csv` recording the schedule actually executed, which
can be checked against the schedule its configuration declared. This is
stronger than trusting that the campaign ran what it said it would.

**Failure-inclusive statistics.** Every failed or timed-out arm remains in the
raw CSV and makes the campaign incomplete; there is no retry path and no
outlier-removal path. A completed campaign is therefore one in which nothing
failed, rather than one in which failures were dropped — a much stronger
guarantee than a mean over surviving trials.

**Self-contained analysis.** The drivers own scheduling, supervision,
integrity hashing, CSV emission and inference, invoke executables directly and
evaluate no shell command. There is no external analysis step whose version
could drift away from the data it consumes.

## What a completed run would *not* establish

**Nothing about cross-node behaviour.** The arms operate on a shared region on
one host, with pipe and TCP as local staging controls. A message fabric copies
the payload on every access; nothing here bounds the inter-node case.

**Nothing comparable across hosts.** The five arms are measured against each
other on one machine. Ratios transfer better than absolute times, but a
campaign on a different memory topology is a different measurement.

**Nothing without reading `status`, `rc` and `signal`.** Because failures stay
in the raw CSV, any summary that ignores those columns is wrong in a direction
that flatters the result. Derived tables must filter, and must say what they
filtered.

## The honest current position

The three drivers exist and are complete. No measurement from them exists
here, and the obstacle is the provenance step rather than the experiment.
Nothing in this directory should be cited as evidence about ePipe transport
cost until `data/raw/` contains driver CSVs from a completed campaign.
