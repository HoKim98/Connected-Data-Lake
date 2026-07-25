# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, planned pre-registration revision `r09`
- Status: Round 09 active; no r09 campaign launched
- Coding budget: `3600 s`
- Coding clock: not started
- Total coding charged: `0.00 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Round start UTC: `2026-07-24T16:19:55Z`
- Local round-start observation: `993572.17 s`
- Coding stop-new-action boundary: to be fixed immediately before the first code action
- Coding hard-stop boundary: to be fixed immediately before the first code action
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Deferred Round 08 packet diagnostic collected: no
- Deferred Round 08 diagnostic oracle collected: no
- Warm-up executed: no
- Recorded query executed: no
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 09 opens only after Round 08 rejected its complete campaign. Its first
read of the deferred packet diagnostic and diagnostic oracle is permitted only
after the required pre-action backup exists. Those diagnostics are control
evidence, not performance results. No Round 08 performance value is eligible
for reading, analysis, reporting, or manuscript binding.

Experiment execution time is exempt from the one-hour coding budget. Code
writing, modification, and debugging under `contrib/` will start a separate
monotonic coding clock immediately before the first such action and stop at a
safe boundary before 3,600 cumulative seconds. Manuscript revision, evidence
reading, experiment execution, PDF construction, and review do not consume
that code budget. Work continues while background experiments run.

This ledger is not a task handoff. The paper remains incomplete, every TODO
and milestone remains unchecked, and the task continues until one substantively
complete eight-page PDF passes eight consecutive qualifying PDF-only reviews
without a byte change.
