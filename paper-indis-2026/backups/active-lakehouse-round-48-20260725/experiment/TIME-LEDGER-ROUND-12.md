# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Status: Round 12 closed; r09 materialization and final deployment admitted; prefreeze oracle output deferred
- Coding budget: `3600 s`
- Coding clock: stopped
- Total coding charged: `2323.74 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Exempt experiment runtime: background prefreeze oracle; elapsed time and output unavailable until Round 13
- Round start UTC: `2026-07-24T17:22:52Z`
- Round end UTC: `2026-07-24T18:03:29Z`
- Local round-start observation: `997349.12 s`
- Local round-end observation: `999785.69 s`
- Coding interval 1 start UTC: `2026-07-24T17:24:05Z`
- Coding interval 1 local monotonic start: `997422.39 s`
- Coding interval 1 end UTC: `2026-07-24T18:02:49Z`
- Coding interval 1 local monotonic end: `999746.13 s`
- Coding interval 1 elapsed: `2323.74 s`
- Coding stop-new-action boundary: `1000902.39 s`
- Coding hard-stop boundary: `1001022.39 s`
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Deferred r09 materialization: available; collection prohibited until the Round 12 pre-action backup exists
- Pre-action backup: `backups/active-lakehouse-round-12-20260724`, 320 files, 4.8 megabytes, build output excluded
- Warm-up executed: no
- Recorded query executed: no
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 12 must create its pre-action backup before reading the r09 materializer's
state, logs, or output. If the background process is still active, Round 12
will not poll it while idle and will continue manuscript and evidence work.

Experiment runtime is exempt from the one-hour code budget. Any code writing,
modification, debugging, build, or deployment repair starts a separately
recorded monotonic interval. Every TODO and milestone remains unchecked.

The required pre-action backup now exists. Round 12 may read the deferred r09
materialization once; any active state returns work to manuscript and evidence
auditing without idle polling.

The first permitted collection found the exact-A100 materializer Succeeded.
Every init and main container terminated with exit code zero and restart count
zero, and its sole PVC is the new r09 claim. No timed query or performance value
exists. Coding interval 1 starts before read-only runtime and volume-free client
deployment.

The final read-only runtime and volume-free client passed the registered
identity, placement, isolation, direct-route, and 100-gigabit-link gates. At
`2026-07-24T18:02:02Z` and local monotonic `999698.70 s`, exactly one
non-measured prefreeze oracle was launched in the client as background PID
`1183`. Its status, log, and output remain unread in Round 12 and may first be
collected only after Round 13 opens and creates its pre-action backup.

Coding interval 1 stopped at `2026-07-24T18:02:49Z` and local monotonic
`999746.13 s`, charging `2323.74 s`. The background oracle does not consume
the coding allocation. No new charged action begins in Round 12.
