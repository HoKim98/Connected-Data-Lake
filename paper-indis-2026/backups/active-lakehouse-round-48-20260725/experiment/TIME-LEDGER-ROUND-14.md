# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Status: Round 14 closed; duplicate observer identity rejected; unique oracle output deferred
- Coding budget: `3600 s`
- Coding clock: stopped
- Total coding charged: `171.14 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Exempt experiment runtime: deferred repaired prefreeze oracle; elapsed time and output unread
- Round start UTC: `2026-07-24T18:25:58Z`
- Round end UTC: `2026-07-24T18:30:52Z`
- Local round-start observation: `1001134.52 s`
- Local round-end observation: `1001429.41 s`
- Coding interval 1 start UTC: `2026-07-24T18:27:21Z`
- Coding interval 1 local monotonic start: `1001217.92 s`
- Coding interval 1 end UTC: `2026-07-24T18:30:12Z`
- Coding interval 1 local monotonic end: `1001389.06 s`
- Coding interval 1 elapsed: `171.14 s`
- Coding stop-new-action boundary: `1004697.92 s`
- Coding hard-stop boundary: `1004817.92 s`
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Deferred repaired prefreeze oracle available: unknown; collection prohibited until the Round 14 pre-action backup exists
- Pre-action backup: `backups/active-lakehouse-round-14-20260724`, 430 files, 15 megabytes, build output excluded
- Warm-up executed: no
- Recorded query executed: no
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 14 must create its pre-action backup before reading the replacement
oracle's process state, log, or output. A successful bound oracle may atomically
publish the frozen configuration and authorize one top-level thirty-record
experiment invocation. That invocation must start before this round's
stop-new-work boundary. Experiment runtime is exempt, and all measurement
output must remain unread until Round 15 opens and creates its own pre-action
backup.

Every TODO and milestone remains unchecked. The paper remains incomplete until
an admitted complete campaign supplies measured bindings, the exact eight-page
PDF is complete, and one unchanged PDF passes eight consecutive qualifying
reviews.

The required pre-action backup now exists. Round 14 may collect the repaired
prefreeze oracle once. No process state, log, output, or result was read before
the backup completed.

The first permitted collection found the replacement oracle stopped with no
output artifact. Its only log line is `empty peer-observation response`; no
performance value exists. The oracle is rejected and cannot freeze
configuration or authorize measurement. Coding interval 1 begins before the
observer-state diagnosis and immutable-identity correction.

Read-only inspection found the nonempty, valid 1,300-range Result Return trace
created by the first rejected oracle under the same record identity. The
storage observer correctly refuses to begin another observation when that
immutable trace name already exists; the client therefore received an empty
control response before workload execution. No observer or trace file is
deleted or overwritten. A replacement oracle must use a new globally unique
record identity and log name.

At `2026-07-24T18:29:13Z` and local monotonic `1001329.89 s`, exactly one
non-measured prefreeze oracle with new record identity
`prefreeze-oracle-r09-a03` was launched as background PID `2196`. Its status,
log, and output remain unread in Round 14 and may first be collected only after
Round 15 opens and creates its pre-action backup.

Coding interval 1 stopped at `2026-07-24T18:30:12Z` and local monotonic
`1001389.06 s`, charging `171.14 s`. The background oracle does not consume
the coding allocation. No new charged action begins in Round 14.
