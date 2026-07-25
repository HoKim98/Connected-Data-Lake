# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Status: Round 12 active; background materialization unread
- Coding budget: `3600 s`
- Coding clock: not started
- Total coding charged: `0.00 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Round start UTC: `2026-07-24T17:22:52Z`
- Local round-start observation: `997349.12 s`
- Coding stop-new-action boundary: to be fixed immediately before the first code action
- Coding hard-stop boundary: to be fixed immediately before the first code action
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Deferred r09 materialization: available; collection prohibited until the Round 12 pre-action backup exists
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
