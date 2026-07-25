# Replacement-Lineage Capture-Closure Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Capture phase: final-capture-closure
- Status: Round 36 closed; 19-row prefix collected once and complete campaign rejected at W020 flow guard
- Start UTC: `2026-07-24T23:51:50Z`
- Start monotonic time: `1020686.75 s`
- End UTC: `2026-07-25T00:18:30Z`
- End monotonic time: `1022286.86 s`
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
- Pre-action backup: `backups/active-lakehouse-round-36-20260724`, 770 files, 48 megabytes, completed before every read of the handed-off runner
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 36 created its mandatory backup before every read of the handed-off
runner and waited beyond the full estimated 30-row runtime window. It checked
PID `47211` exactly once and found it exited. The remote and local validators
both rejected an orphan warm-up `W020-practical-c03-p2-A`; the timed child was
never started because the warm-up flow guard was inadmissible.

Round 36 created one remote 94-entry SHA-256 manifest and transferred the
campaign root and manifest once. All 94 entries match locally. The preserved
collection contains 20 warm-ups, 19 raw records, 39 flow records, one invocation
round, no partial file, and the runner log. The W020 flow object records one
rejected IPv6 frame, zero capture drops, zero pre-window packets, zero
post-window packets, zero ambiguous-window packets, and zero timestamp errors.
The collected root is preserved under
`evidence/rejected-campaign-r09-round35-ipv6-w020`; none of its performance
values is eligible for analysis, figures, tables, or manuscript binding.

Every TODO and milestone remains unchecked. The paper remains incomplete and
final completed-PDF review remains `0/8`.
