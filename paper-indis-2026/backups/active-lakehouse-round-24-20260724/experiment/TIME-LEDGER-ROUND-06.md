# Combined Coding and Experiment Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`
- Status: Round 06 closed below the combined limit
- Combined budget: `3600 s`
- Coding-dominant interval charged: `1502.92 s`
- Experiment-and-deployment-dominant interval charged: `600.00 s`
- Total charged: `2102.92 s`
- Start UTC: `2026-07-24T14:13:32Z`
- Start monotonic time: `985989.06 s`
- Stop-buffer threshold: `3480 s`
- Hard stop: `3600 s`
- No-new-charged-action time: `989469.06 s`
- Mandatory hard-stop time: `989589.06 s`
- End UTC: `2026-07-24T14:48:35Z`
- End monotonic time: `988091.98 s`
- Round 05 background state: collected once and admitted
- Warm-up executed: no
- Recorded query executed: no
- Result binding produced: no
- Final PDF review count: `0/8`

Every Kubernetes call must name `/home/h/.kube/config` and the `mobilex`
context. The analytical client is exact Control Plane host
`00000000-0000-0000-0000-ac1f6bc7c432`; the storage application is exact A100
host `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`. Desktop nodes and unlisted
fallbacks are prohibited.

Round 06 admitted the Round 05 materialization, repaired the runtime opening,
froze the final r06 exact-node client and runtime, executed one explicit
non-measured oracle, and published the immutable frozen configuration. The
oracle is neither a warm-up nor a timed record. The evidence root contains
zero warm-up and zero raw records at closure. A measurement round must bind
its invocation evidence to the Control Plane client's monotonic clock; the
local ledger clock is retained here solely for the user's combined one-hour
work limit.

This ledger is an internal budget record, not a task handoff. The paper task
continues across subsequent one-hour rounds and may terminate only after one
unchanged completed PDF passes eight consecutive qualifying PDF-only
adversarial validation rounds.
