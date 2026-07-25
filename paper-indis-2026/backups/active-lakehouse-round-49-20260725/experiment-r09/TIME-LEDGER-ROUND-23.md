# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Status: Round 23 closed; pre-repair replacement oracle handed off unread and excluded from the final admitted lineage
- Coding budget: `3600 s`
- Coding clock: stopped at `2026-07-24T21:37:08Z`, local monotonic `1012604.88 s`
- Stop-new-work boundary: local monotonic `1013869.72 s`
- Hard-stop boundary: local monotonic `1013989.72 s`
- Total coding charged: `2215.16 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Exempt experiment runtime: rejected non-measured oracle plus replacement oracle `prefreeze-oracle-r09-v6-a06`; replacement state, log, output, value, and exact runtime unread
- Round start UTC: `2026-07-24T20:58:06Z`
- Round end UTC: `2026-07-24T21:37:08Z`
- Local round-start observation: `1010263.28 s`
- Local round-end observation: `1012604.88 s`
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Pre-action backup: `backups/active-lakehouse-round-23-20260724`, 495 files, 17 megabytes, completed before every oracle read
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 23 must create its pre-action backup before reading the repaired oracle's
process state, log, output, artifact, value, or exact runtime. After backup it
may perform one collection. Any admitted oracle may then establish a new
immutable freeze for the repaired client before a new thirty-record background
campaign begins.

The mandatory backup preceded the single collection. The first oracle process had
exited, its registered output object did not exist, and its log contained only
an AF_PACKET permission failure. The log is preserved without mutation under
`evidence/rejected-prefreeze-oracle-r09-v6-a05-net-raw`; the failed launch
supplies no measured value. Round 23 restored the executable's capture
authority without changing its bytes or the client Pod identity, IP, node, or
zero restart count. Exactly one replacement oracle
`prefreeze-oracle-r09-v6-a06` started at `2026-07-24T21:10:53Z`, analytical-
client monotonic `21744919.59 s`, as PID `17138`. Round 23 will not inspect its
state, log, output, value, or runtime; collection is deferred until a later
round creates its mandatory pre-action backup.

Every TODO and milestone remains unchecked. The paper remains incomplete until
an admitted complete campaign supplies independently reproduced bindings, the
exact eight-page PDF is complete, and one unchanged PDF passes eight
consecutive qualifying reviews.

Round 23 stopped its sole coding interval after `2215.16 s`, below the
independent `3600 s` ceiling. The `a06` oracle remains unread background work,
but its pre-repair publication path makes it ineligible for the final admitted
lineage regardless of its workload result. Collection is deferred until Round
24 creates its mandatory pre-action backup.
