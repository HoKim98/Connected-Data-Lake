# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Status: Round 17 closed; first version-four oracle rejected; unique replacement oracle output deferred
- Coding budget: `3600 s`
- Coding clock: stopped
- Total coding charged: `143.77 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Exempt experiment runtime: replacement version-four prefreeze oracle; elapsed time and output unread
- Round start UTC: `2026-07-24T19:30:11Z`
- Round end UTC: `2026-07-24T19:33:33Z`
- Local round-start observation: `1004987.66 s`
- Local round-end observation: `1005189.85 s`
- Coding interval 1 start UTC: `2026-07-24T19:31:09Z`
- Coding interval 1 local monotonic start: `1005046.08 s`
- Coding interval 1 end UTC: `2026-07-24T19:33:33Z`
- Coding interval 1 local monotonic end: `1005189.85 s`
- Coding interval 1 elapsed: `143.77 s`
- Coding stop-new-action boundary: `1008526.08 s`
- Coding hard-stop boundary: `1008646.08 s`
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Deferred version-four oracle available: first attempt rejected after backup; replacement output unread
- Pre-action backup: `backups/active-lakehouse-round-17-20260724`, 458 files, 16 megabytes, build output excluded
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 17 must create its pre-action backup before reading the oracle's process
state, log, output, artifacts, or values. If it is still running, Round 17 will
not poll it while idle and will continue manuscript work. Any completed output
is first admitted and analyzed in this round only after the backup.

Every TODO and milestone remains unchecked. The paper remains incomplete until
an admitted complete campaign supplies measured bindings, the exact eight-page
PDF is complete, and one unchanged PDF passes eight consecutive qualifying
reviews.

The required pre-action backup now exists. Round 17 may collect the oracle
once. No process state, log, output, artifact, or value was read before the
backup completed.

Coding interval 1 begins before the single permitted collection and every
admission, freeze, execution, analysis, binding, and manuscript action that may
follow.

The first permitted collection found the oracle exited without publishing an
artifact. Its log records zero kernel drops, exact 171,858-to-171,858
capture/processing accounting, both required S3 and Result Return endpoints,
and one in-window packet outside the registered flow classification. The
attempt is preserved under `evidence/rejected-prefreeze-oracle-r09-v6-a01` and
is ineligible for every performance use.

Because the previous version-three oracle admitted the same two-flow topology
with zero unrelated packet and the version-four attempt had exact lossless
accounting, Round 17 launched one replacement non-measured oracle with the new
globally unique identity `prefreeze-oracle-r09-v6-a02`. It started at
`2026-07-24T19:33:22Z`, client monotonic `21739068.52 s`, as background PID
`1749`. Round 17 did not inspect its status, log, output, or values. Collection
is deferred until Round 18 opens and creates its required pre-action backup.

Coding interval 1 stopped at `2026-07-24T19:33:33Z` and local monotonic
`1005189.85 s`, charging `143.77 s`, below the independent code-only one-hour
ceiling. Background experiment runtime is exempt. Every milestone and TODO
remains unchecked, the paper remains incomplete, and final review remains
`0/8`.
