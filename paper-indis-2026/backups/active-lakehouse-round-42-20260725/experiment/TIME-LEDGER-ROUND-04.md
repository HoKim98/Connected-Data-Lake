# Combined Coding and Experiment Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`
- Status: Round 04 closed
- Combined budget: `3600 s`
- Coding-dominant interval charged: `2549.90 s`
- Experiment-and-deployment-dominant interval charged: `504.51 s`
- Total charged: `3054.41 s`
- Start UTC: `2026-07-24T12:55:28Z`
- Start monotonic time: `981304.51 s`
- End UTC: `2026-07-24T13:46:22Z`
- End monotonic time: `984358.92 s`
- Stop-buffer threshold: `3480 s`
- Hard stop: `3600 s`
- No-new-charged-action time: `984784.51 s`
- Mandatory hard-stop time: `984904.51 s`
- Round 03 background state: eligible for collection in this round
- Round 03 background state collected: yes; rejected without a result
- Round 04 replacement materialization: launched as background work; state and outputs unread
- Background workload handed off: yes
- Background result access deferred to a later round: yes
- Warm-up executed: no
- Recorded query executed: no
- Result binding produced: no
- Final PDF review count: `0/8`

Every Kubernetes call must name `/home/h/.kube/config` and the `mobilex`
context. The analytical client is exact Control Plane host
`00000000-0000-0000-0000-ac1f6bc7c432`; the storage application is exact A100
host `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`. Desktop nodes and unlisted
fallbacks are prohibited.

Round 04 first repairs the three source and evidence-contract blockers left by
the final Round 03 independent audit. It may then collect the Round 03
background materialization state. A failed, partial, expired, or inconsistent
artifact is not a result. Performance execution remains closed until all
frozen-oracle, resource, environment, route, operation, scalar, and evidence
admission gates pass.

Round 04 collected and rejected the Round 03 materialization because its
preparation step treated the container-created empty working directory as
existing data. Read-only inspection established that no dataset or result was
present. The strict empty-volume repair passed its local positive and negative
cases, and a replacement materialization was launched on the exact A100 host.
Its state and output remain unread until Round 05.

The coding interval closed at `984358.92 s`, before both the `3480 s`
stop-new threshold and the `3600 s` hard stop. The final end-to-end boundary
source synchronization was interrupted at this safe round boundary and is
explicitly carried into Round 05 before any runtime deployment or warm-up.

This ledger is an internal budget record, not a task handoff. The paper task
continues across subsequent one-hour rounds and may terminate only after one
unchanged completed PDF passes eight consecutive qualifying PDF-only
adversarial validation rounds.
