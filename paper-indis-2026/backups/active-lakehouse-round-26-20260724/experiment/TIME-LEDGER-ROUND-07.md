# Combined Coding and Experiment Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`
- Status: Round 07 closed; r05 campaign rejected; r08 background materialization launched
- Combined budget: `3600 s`
- Coding-and-campaign-repair-dominant interval charged: `780.42 s`
- Experiment-and-deployment-dominant interval charged: `1279.14 s`
- Total charged: `2059.56 s`
- Start UTC: `2026-07-24T14:50:50Z`
- End UTC: `2026-07-24T15:25:09Z`
- Local budget-clock start: `988226.61 s`
- Local budget-clock end: `990286.17 s`
- Local no-new-charged-action time: `991706.61 s`
- Local mandatory hard-stop time: `991826.61 s`
- Client measurement-clock start: `21722116.18 s`
- Client measurement stop-new-work time: `21725596.18 s`
- Client measurement hard-stop time: `21725716.18 s`
- Stop-buffer threshold: `3480 s`
- Hard stop: `3600 s`
- Rejected frozen configuration SHA-256: `e2854924bb12b0a5c8669647ebda00eaaf143c45ce4be7fcd793f40290359dcd`
- Warm-up executed: yes — W001 and W002 admitted; W003 complete but inadmissible
- Recorded query executed: yes — R001 and R002 individually admitted only inside the rejected campaign
- Result binding produced: no
- Final PDF review count: `0/8`
- Disposition: complete r05 campaign rejected; no manuscript-eligible value
- New r08 namespace created: yes, `indis26-lakehouse-q6-20260724-r08`
- New r08 PersistentVolumeClaim created: yes, `iceberg-q6-sf100-r08`
- New r08 materialization: launched in background; progress and result not read in Round 07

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

Round 07 is charged conservatively as one continuous interval through the
atomic closing write, with five seconds added after the final observed local
clock to cover the closing records. The first `1279.14 s` through W003's
terminal admission decision are classified as experiment-and-deployment
dominant; the remaining continuous repair, preservation, rebuild,
re-registration, and new-campaign launch interval is classified as
coding-and-campaign-repair dominant. The total is below both the 3,480-second
stop-new-work boundary and the 3,600-second hard stop.

The complete r05 attempt is rejected under the pre-registered packet-capture
rule. Its remote evidence is recoverably preserved under
`evidence/rejected-campaign-r07-flow-guard/`; its local publication and the
earlier capability-deficient pre-freeze root are preserved separately. No
record was deleted, repaired, repeated, or bound. Revision r08 was registered
before its new namespace, PVC, schedule, and background materialization were
created. No r08 background progress or result was collected in this round.
