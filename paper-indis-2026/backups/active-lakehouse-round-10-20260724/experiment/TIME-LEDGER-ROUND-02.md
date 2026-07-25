# Combined Coding and Experiment Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`
- Status: Round 02 closed
- Combined budget: `3600 s`
- Coding-dominant interval charged: `1364.00 s`
- Experiment-and-deployment-dominant interval charged: `1013.32 s`
- Total charged: `2377.32 s`
- Start UTC: `2026-07-24T08:06:30Z`
- Start monotonic time: `963966.72 s`
- End UTC: `2026-07-24T08:46:07Z`
- End monotonic time: `966344.04 s`
- Stop-buffer threshold: `3480 s`
- Hard stop: `3600 s`
- Namespace created: yes, `indis26-lakehouse-q6-20260724-r02`
- PersistentVolumeClaim created: yes, new and Bound
- Dataset materialization: launched as background work; state and outputs unread
- Warm-up executed: no
- Recorded query executed: no
- Result binding produced: no
- Background workload handed off: yes
- Background result access deferred to a later round: yes

Round 02 continues the source and deployment preparation left open by Round
01. Every Kubernetes call must name `/home/h/.kube/config` and the `mobilex`
context. The analytical client is fixed to Control Plane host
`00000000-0000-0000-0000-ac1f6bc7c432`; the storage application is fixed to
A100 host `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`. The user records these hosts
as connected by the same-rack 100-gigabit-per-second top-of-rack fabric. Only
the A100 pod may mount the new volume. The Control Plane client must access
both S3 ranges and Result Return through the A100 endpoint. Desktop nodes are
ineligible without fallback.

No new charged action may start at or after monotonic time `967446.72 s`.
Active work must stop by monotonic time `967566.72 s`.

The two charged intervals form one conservative, gap-free partition of the
entire monotonic span. The boundary is the 2026-07-24T08:29:14Z Control Plane
route observation. Concurrent source, build, functional, image, and deployment
work is therefore counted once rather than hidden or double-counted. The
combined duration is exactly `966344.04 - 963966.72 = 2377.32 s`, which is
within the 3,600-second limit and precedes the 3,480-second stop buffer.

Round 02 froze the common Iceberg plan and raw-evidence contracts, completed
the local multi-file and S3-backed Iceberg functional checks, built and loaded
the three experiment images on their exact hosts, and created only the new
namespace, new volume claim, new runtime Secret, and exact-A100
materialization pod. The pod was created at the end time shown above and
reported `Init:0/3` on the frozen A100 host in the immediate creation response.
No later pod state, log, generated file, metadata object, scalar, timing,
traffic, or bandwidth value was read in this round. Runtime and client pods
remain uncreated.
