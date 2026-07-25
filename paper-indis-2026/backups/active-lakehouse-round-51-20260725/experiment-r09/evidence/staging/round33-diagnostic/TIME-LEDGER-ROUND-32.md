# Diagnostic-Collection Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Capture phase: rejected-campaign diagnostic collection
- Status: Round 32 active; W013 failure collected; stale endpoint-observer recovery in progress
- Start UTC: `2026-07-24T23:20:41Z`
- Start monotonic time: `1018818.28 s`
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
- Coding clock: interval 1 started at `2026-07-24T23:23:10Z`, local monotonic `1018967.05 s`
- Stop-new-work boundary: local monotonic `1022447.05 s`
- Hard-stop boundary: local monotonic `1022567.05 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Pre-action backup: `backups/active-lakehouse-round-32-20260724`, 596 files, 27 megabytes, completed before every diagnostic process-state, log, output, artifact, or runtime read
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 32 created its mandatory backup before the first process-state, log,
output, artifact, or runtime read from the isolated W013 diagnostic. It will
collect that diagnostic once after exit, finalize Round 31's exact exempt
runtime if available, and use only the failure reason to determine recovery.
No diagnostic value can enter analysis or the manuscript.

The single collection found no W013 warm-up, flow, or raw artifact. Its bounded
log reports `empty peer-observation response` before the DataFusion action. The
storage-side W013 trace is absent, while the endpoint observer rejected a new
BEGIN without a response. This identifies retained active observer state from
the aborted predecessor rather than a performance result. Round 32 started its
debugging clock before any observer recovery or replacement diagnostic.

Every TODO and milestone remains unchecked. The paper remains incomplete and
final completed-PDF review remains `0/8`.
