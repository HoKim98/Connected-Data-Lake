# Combined Coding and Experiment Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`
- Status: Round 07 open
- Combined budget: `3600 s`
- Coding-dominant interval charged: `0.00 s`
- Experiment-and-deployment-dominant interval charged: `0.00 s`
- Total charged: `0.00 s`
- Start UTC: `2026-07-24T14:50:50Z`
- Local budget-clock start: `988226.61 s`
- Local no-new-charged-action time: `991706.61 s`
- Local mandatory hard-stop time: `991826.61 s`
- Client measurement-clock start: `21722116.18 s`
- Client measurement stop-new-work time: `21725596.18 s`
- Client measurement hard-stop time: `21725716.18 s`
- Stop-buffer threshold: `3480 s`
- Hard stop: `3600 s`
- Frozen configuration SHA-256: `eb5ab99b359db3703ab4b532574bf9dbe115eaefc13647d1aa5254653e22d3c0`
- Warm-up executed: no
- Recorded query executed: no
- Result binding produced: no
- Final PDF review count: `0/8`

Every Kubernetes call names `/home/h/.kube/config` and the `mobilex` context.
The analytical client is exact Control Plane host
`00000000-0000-0000-0000-ac1f6bc7c432`; the storage application is exact A100
host `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`. Desktop nodes and unlisted
fallbacks are prohibited.

The user's combined one-hour work limit is enforced on the local budget clock.
The evidence runner and every child client execute on the exact Control Plane
node, so the immutable invocation-round object uses that node's separately
recorded monotonic clock. Both clocks were observed when this ledger opened,
and each has the same 3,480-second stop-new-work and 3,600-second hard-stop
interval.

This ledger is an internal budget record, not a task handoff. The paper task
continues across subsequent one-hour rounds and may terminate only after one
unchanged completed PDF passes eight consecutive qualifying PDF-only
adversarial validation rounds.
