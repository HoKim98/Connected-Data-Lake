# Recovery-Diagnostic Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Capture phase: rejected-campaign diagnostic recovery
- Status: Round 31 closed; practical warm-up diagnostic handed off unread; exact exempt runtime pending backed Round 32 collection
- Start UTC: `2026-07-24T23:08:49Z`
- Start monotonic time: `1018105.68 s`
- End UTC: `2026-07-24T23:19:43Z`
- End monotonic time: `1018759.82 s`
- Total coding charged: `584.50 s`
- Exempt experiment runtime: unavailable; diagnostic exited before publishing an atomic warm-up runtime artifact
- Background workload handed off: yes
- Background result access deferred to a later round: yes
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Coding budget: `3600 s`
- Coding clock: interval 1 started at `2026-07-24T23:09:58Z`, local monotonic `1018175.32 s`, and stopped at `2026-07-24T23:19:43Z`, local monotonic `1018759.82 s`
- Stop-new-work boundary: local monotonic `1021655.32 s`
- Hard-stop boundary: local monotonic `1021775.32 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Pre-action backup: `backups/active-lakehouse-round-31-20260724`, 594 files, 27 megabytes, completed before every source modification, build, deployment, cluster observation, or diagnostic launch
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 31 created its mandatory backup before every source modification, build,
deployment, cluster observation, or diagnostic launch. The evidence runner now
preserves the practical warm-up client's actual exit status and bounded stderr
instead of replacing them with a generic validation error. Two focused
regressions and all 55 evidence tests passed. The exact diagnostic release has
SHA-256
`611b18ce76a322fe40bda5b2fe9e758d28e8bf8368b84ad4a035d787054fbc44`;
the preceding release remains recoverable on the client.

Reobservation matched the exact Control Plane and A100 Pod UIDs, PodIPs,
permitted nodes, readiness, zero restarts, bound PVC, route, `eth0` ifindex,
client identity, and packet-capture authority. A separate diagnostic root was
created from the rejected 12-row prefix only so its next schedule position is
the failed practical warm-up. The root is not an active or final lineage.
Invocation `round-31` was atomically published there, and exactly one
diagnostic row was launched as background PID `41453`. Round 31 inspected no
subsequent process state, log, output, artifact, value, or runtime. Backed Round
32 collected it once and found that it exited before publishing any W013
artifact, so no exact child-process runtime is recoverable.

The rejected 12-row prefix will never be restored to the active lineage or
used as a performance result.

Every TODO and milestone remains unchecked. The paper remains incomplete and
final completed-PDF review remains `0/8`.
