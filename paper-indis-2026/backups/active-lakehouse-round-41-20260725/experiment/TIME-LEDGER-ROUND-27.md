# Final-Lineage Capture Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Capture phase: opening
- Status: Round 27 closed; fresh opening observation admitted; active freeze pending
- Start UTC: `2026-07-24T22:03:39Z`
- End UTC: `2026-07-24T22:18:55Z`
- Start monotonic time: `1014196.16 s`
- End monotonic time: `1015111.89 s`
- Total coding charged: `867.03 s`
- Exempt experiment runtime: `0.00 s`
- Background workload handed off: no
- Background result access deferred to a later round: no
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Coding budget: `3600 s`
- Coding clock: interval 1 started at `2026-07-24T22:04:28Z`, local monotonic `1014244.86 s`, and stopped at `2026-07-24T22:18:55Z`, local monotonic `1015111.89 s`
- Stop-new-work boundary: local monotonic `1017724.86 s`
- Hard-stop boundary: local monotonic `1017844.86 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Pre-action backup: `backups/active-lakehouse-round-27-20260724`, 516 files, 18 megabytes, completed before every cluster observation and source modification
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 27 created its pre-action backup before every cluster observation and
source modification. The fail-closed opening-gate publisher was added only
under `contrib/` and independently passed all 53 evidence tests. The deployed
release SHA-256 is
`c867a63776a6bd4c5967dde68a75e595e620dd72e8dbe6faaf4a0a496269a84d`.

Fresh controller and host observations retained the exact client and storage
Pod UIDs, PodIPs, permitted nodes, readiness, zero restart counts, bound
experiment PVC/PV, read-only storage mount, volume-free client, direct PodIP
route, `eth0` ifindex 310, and 100-gigabit-per-second `master` host path. No
Kubernetes Service exists in the namespace. The exact Control Plane client
then probed the direct S3 and Result Return endpoints and atomically published
the admitted opening object at analytical-client monotonic time
`21748969253792025`. Its local and remote SHA-256 is
`450a2b896960c68a484d9cae458cf7d976e222fa6e511e037cbe5ffb4615f43e`.
The object remains in staging and no active frozen configuration was created in
this round.

Every TODO and milestone remains unchecked. The paper remains incomplete and
final completed-PDF review remains `0/8`.
