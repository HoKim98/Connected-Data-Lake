# Combined Coding and Experiment Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`
- Status: Round 05 closed below limit
- Combined budget: `3600 s`
- Coding-dominant interval charged: `1269.25 s`
- Experiment-and-deployment-dominant interval charged: `186.00 s`
- Total charged: `1455.25 s`
- Start UTC: `2026-07-24T13:48:04Z`
- Start monotonic time: `984460.62 s`
- End UTC: `2026-07-24T14:12:19Z`
- End monotonic time: `985915.87 s`
- Stop-buffer threshold: `3480 s`
- Hard stop: `3600 s`
- No-new-charged-action time: `987940.62 s`
- Mandatory hard-stop time: `988060.62 s`
- Round 04 background state: eligible for collection in this round
- Warm-up executed: no
- Recorded query executed: no
- Result binding produced: no
- Final PDF review count: `0/8`

Every Kubernetes call must name `/home/h/.kube/config` and the `mobilex`
context. The analytical client is exact Control Plane host
`00000000-0000-0000-0000-ac1f6bc7c432`; the storage application is exact A100
host `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`. Desktop nodes and unlisted
fallbacks are prohibited.

Round 05 collected the Round 04 background state once and rejected its failed
volume preparation without using a performance value. It then created the new
r05 claim, corrected the storage work directory, and launched the r05
materialization at `2026-07-24T13:51:10Z`. The launch and every later output
remain deferred to Round 06.

The round synchronized the full-query boundary, path-typed flow evidence,
frozen engine controls, typed-scalar gates, analyzer, and evidence contract.
Formatting, workspace compilation, all 30 tests, and the optimized client,
evidence, and analysis builds passed. The r05 client image was imported only
to the registered Control Plane node and passed strict server-side dry-run.
No client or runtime Pod, warm-up, recorded query, result binding, or final PDF
review was created.

The combined charge conservatively covers every second from Round 05 opening
through the final image and manifest gate. The initial 186 seconds through the
r05 background launch are experiment-and-deployment-dominant; the remaining
1269.25 seconds are charged as coding-dominant, including later packaging and
deployment checks rather than excluding them. The total is below both the
3,480-second stop-new threshold and the 3,600-second hard stop.

This ledger is an internal budget record, not a task handoff. The paper task
continues across subsequent one-hour rounds and may terminate only after one
unchanged completed PDF passes eight consecutive qualifying PDF-only
adversarial validation rounds.
