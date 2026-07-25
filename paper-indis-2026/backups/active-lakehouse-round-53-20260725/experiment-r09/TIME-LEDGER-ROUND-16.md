# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Status: Round 16 closed; rejected warm-up preserved; unique version-four oracle output deferred
- Coding budget: `3600 s`
- Coding clock: stopped
- Total coding charged: `3006.13 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Exempt experiment runtime: unique version-four prefreeze oracle; elapsed time and output unread
- Round start UTC: `2026-07-24T18:37:14Z`
- Round end UTC: `2026-07-24T19:28:24Z`
- Local round-start observation: `1001811.08 s`
- Local round-end observation: `1004880.93 s`
- Coding interval 1 start UTC: `2026-07-24T18:38:18Z`
- Coding interval 1 local monotonic start: `1001874.80 s`
- Coding interval 1 end UTC: `2026-07-24T19:28:24Z`
- Coding interval 1 local monotonic end: `1004880.93 s`
- Coding interval 1 elapsed: `3006.13 s`
- Coding stop-new-action boundary: `1005354.80 s`
- Coding hard-stop boundary: `1005474.80 s`
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Deferred thirty-record runner available: rejected after the Round 16 pre-action backup
- Pre-action backup: `backups/active-lakehouse-round-16-20260724`, 441 files, 15 megabytes, build output excluded
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 16 must create its pre-action backup before reading the runner's process
state, log, artifacts, or values. If it is still running, Round 16 will not poll
it while idle and will continue manuscript and evidence work. Any completed
output is first admitted and analyzed in this round only after the backup.

Every TODO and milestone remains unchecked. The paper remains incomplete until
an admitted complete campaign supplies measured bindings, the exact eight-page
PDF is complete, and one unchanged PDF passes eight consecutive qualifying
reviews.

The required pre-action backup now exists. Round 16 may collect the runner once.
No process state, log, artifact, or performance value was read before the
backup completed.

The first permitted collection found the runner stopped at the first warm-up:
`W001-core-c01-p1-B` was inadmissible only at `flow_guard`, so the timed process
did not start. Exactly one warm-up and one flow object exist; zero raw record
exists and no performance value was produced. Coding interval 1 begins before
diagnosis and any repair.

The complete failed evidence was moved unchanged to
`evidence/rejected-campaign-r09-warmup-flow-tail`. Its packet accounting shows
one IPv6 frame received after the workload boundary. No byte, timing, or
performance value from that rejected attempt is eligible for the paper.

A first synchronous-seal repair was built and installed only in the disposable
client, but independent source audit rejected it before any oracle, warm-up, or
timed query: filter replacement was not an in-flight packet barrier, dequeue
time was not packet-arrival time, and one error path did not guarantee cleanup.
The prior local freeze was preserved under
`evidence/rejected-local-r09-freeze-before-v5`; the active final evidence root
was recreated empty.

The replacement version-four guard opens capture inactive, obtains mandatory
kernel realtime timestamps, brackets both monotonic workload boundaries with
realtime observations, and admits only timestamps strictly inside the
measurement interval. It partitions every received packet into in-window,
pre-window, post-window, ambiguous, or timestamp-error classes; requires exact
cumulative packet statistics and zero drop, ambiguity, or timestamp error; and
guarantees end-boundary and capture cleanup. The evidence publisher and
independent analyzer enforce the same interval-intersection and accounting
rules. Formatting, all-target checks, and all 56 workspace tests passed. The
raw schema contains 520 unique six-field rows.

The version-four client image was imported only on exact Control Plane node
`00000000-0000-0000-0000-ac1f6bc7c432`. After exact-UID verification, the
disposable client and runtime were recreated on their permitted nodes. The new
client UID is `51971c92-71d1-47e4-80e2-3b604017e9f9`, PodIP
`10.48.27.222`, and `eth0` ifindex 308 with zero volumes and zero restarts. The
new runtime UID is `dba802d0-aab9-490a-9c80-de521c57ddfb`, PodIP
`10.48.87.99`, with its sole experiment claim read-only and both containers at
zero restarts. The direct route uses source `10.48.27.222`, gateway
`10.48.27.237`, and effective MTU 1450. The immutable snapshot remains
`3572343198775291092`, with 50 files and 600,037,902 rows.

The refreshed route, environment, opening, resource-isolation, run-sheet, and
template files were copied byte-identically to the new client. Exactly one
non-measured oracle with globally unique identity
`prefreeze-oracle-r09-v6-a01` was launched as background PID `818`; its launch
was observed no later than `2026-07-24T19:28:24Z` and local monotonic
`1004880.93 s`. Round 16 did not inspect its process state, log, output, or any
value. Collection is deferred until Round 17 opens and creates its required
pre-action backup.

Coding interval 1 stopped at `2026-07-24T19:28:24Z` and local monotonic
`1004880.93 s`, charging `3006.13 s`, below the independent code-only one-hour
ceiling. Background experiment runtime is exempt. Every milestone and TODO
remains unchecked, the paper remains incomplete, and final review remains
`0/8`.
