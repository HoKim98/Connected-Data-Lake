# Final-Lineage Capture Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Capture phase: final-capture-closure
- Status: Round 30 closed; backed collection admitted only the 12-row core prefix; complete campaign rejected; no result binding
- Start UTC: `2026-07-24T22:37:52Z`
- Start monotonic time: `1016249.16 s`
- End UTC: `2026-07-24T23:05:52Z`
- End monotonic time: `1017928.57 s`
- Total coding charged: `0.00 s`
- Exempt experiment runtime: `0.00 s`
- Background workload handed off: no
- Background result access deferred to a later round: no
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Coding budget: `3600 s`
- Coding clock: not started
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Pre-action backup: `backups/active-lakehouse-round-30-20260724`, 532 files, 18 megabytes, completed before every read of the handed-off runner
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 30 created its pre-action backup before every read of the handed-off
runner. While the background experiment proceeded, paper and closure-input
work continued without reading state, logs, artifacts, values, or runtime. The
single process-state check and collection occurred only after the full 30-row
runtime window had elapsed. The remote validator admitted exactly 12
contiguous core records rather than the registered 30. The runner stopped at
the first practical warm-up before publishing `W013`, so no controller-final
observation or capture admission was created.

The remote SHA-256 manifest was verified locally for all 59 collected files.
The collected prefix, its manifest, and the sole runner log were moved without
byte change to
`evidence/rejected-campaign-r09-round29-practical-warmup`. The campaign is
incomplete and supplies no performance value. Round 30 performed no source
modification, build, deployment, experiment launch, analysis, figure creation,
or manuscript result binding; its coding clock never started.

Every TODO and milestone remains unchecked. The paper remains incomplete and
final completed-PDF review remains `0/8`.
