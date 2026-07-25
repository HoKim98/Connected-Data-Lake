# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Status: Round 13 active; deferred prefreeze oracle unread pending pre-action backup
- Coding budget: `3600 s`
- Coding clock: not started
- Total coding charged: `0.00 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Exempt experiment runtime: deferred prefreeze oracle; elapsed time and output unread
- Round start UTC: `2026-07-24T18:03:45Z`
- Local round-start observation: `999801.65 s`
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Deferred prefreeze oracle available: unknown; collection prohibited until the Round 13 pre-action backup exists
- Pre-action backup: pending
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
