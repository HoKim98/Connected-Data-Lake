# Final-Lineage Capture Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Capture phase: opening
- Status: Round 27 active; fresh opening observation pending mandatory pre-action backup
- Start UTC: `2026-07-24T22:03:39Z`
- Start monotonic time: `1014196.16 s`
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
- Pre-action backup: pending
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 27 will create its pre-action backup before every cluster observation and
source modification. It will add the missing fail-closed opening-gate publisher
only under `contrib/`, generate a fresh observation inside the exact Control
Plane client clock domain, and verify the current client, storage runtime,
network path, and evidence template without creating the active freeze.

Every TODO and milestone remains unchecked. The paper remains incomplete and
final completed-PDF review remains `0/8`.
