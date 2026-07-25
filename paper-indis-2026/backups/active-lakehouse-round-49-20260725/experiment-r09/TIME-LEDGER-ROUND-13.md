# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Status: Round 13 closed; failed oracle rejected; repaired replacement oracle output deferred
- Coding budget: `3600 s`
- Coding clock: stopped
- Total coding charged: `1159.68 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Exempt experiment runtime: deferred prefreeze oracle; elapsed time and output unread
- Round start UTC: `2026-07-24T18:03:45Z`
- Round end UTC: `2026-07-24T18:25:30Z`
- Local round-start observation: `999801.65 s`
- Local round-end observation: `1001107.26 s`
- Coding interval 1 start UTC: `2026-07-24T18:05:22Z`
- Coding interval 1 local monotonic start: `999898.69 s`
- Coding interval 1 end UTC: `2026-07-24T18:24:41Z`
- Coding interval 1 local monotonic end: `1001058.37 s`
- Coding interval 1 elapsed: `1159.68 s`
- Coding stop-new-action boundary: `1003378.69 s`
- Coding hard-stop boundary: `1003498.69 s`
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Deferred prefreeze oracle available: unknown; collection prohibited until the Round 13 pre-action backup exists
- Pre-action backup: `backups/active-lakehouse-round-13-20260724`, 425 files, 15 megabytes, build output excluded
- Warm-up executed: no
- Recorded query executed: no
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 13 must create its pre-action backup before reading the background oracle's
process state, log, or output. A successful oracle may freeze configuration and
authorize one top-level thirty-record experiment invocation. Experiment runtime
is exempt; its output must remain unread until Round 14 opens and creates its
own pre-action backup.

Every TODO and milestone remains unchecked. The paper remains incomplete until
an admitted complete campaign supplies measured bindings, the exact eight-page
PDF is complete, and one unchanged PDF passes eight consecutive qualifying
reviews.

The required pre-action backup now exists. Round 13 may collect the deferred
prefreeze oracle once. No oracle state, log, output, or result was read before
the backup completed.

The first permitted collection found the oracle process stopped with no output
artifact. Its only log line is `prefreeze oracle flow guard rejected:
capture-or-accounting,required-flow-set`; no performance value exists. The
oracle is rejected and cannot freeze configuration or authorize measurement.
Coding interval 1 begins before diagnosis and any repair.

The accounting diagnosis found a fail-closed finalization race already
preserved in a rejected same-path guard. The repaired capture seals future
packet admission before its statistics snapshot, drains counted frames with a
bounded retry, removes per-frame shared locking, increases its receive buffer,
and retains simultaneous workload and guard failures. All 52 integrated tests,
formatting, all-target compilation, and the optimized client build passed.

The repaired image was imported only to the exact Control Plane node. The old
zero-volume client was removed after exact identity verification, and its
replacement is Ready with UID `a3547187-0ef7-4ab4-ae98-634fa87b677c`, PodIP
`10.48.27.77`, `eth0` ifindex 304, zero volume, zero restarts, and the unchanged
four-CPU request/eight-CPU limit. The opening evidence, compact template, and
thirty-row run sheet are byte-identical inside the replacement client.

At `2026-07-24T18:22:22Z` and local monotonic `1000918.68 s`, exactly one
replacement non-measured prefreeze oracle was launched in the repaired client
as background PID `935`. Its status, log, and output remain unread in Round 13
and may first be collected only after Round 14 opens and creates its pre-action
backup.

The active raw evidence dictionary and prose contract now match the implemented
oracle binding, top-level invocation boundary, child launch/completion clocks,
and code-only charge with separately exempt experiment runtime. The CSV has
496 unique artifact/path rows with six fields each and no stale combined-charge
key. Coding interval 1 stopped at `2026-07-24T18:24:41Z` and local monotonic
`1001058.37 s`, charging `1159.68 s`. No new charged action begins in Round 13.
