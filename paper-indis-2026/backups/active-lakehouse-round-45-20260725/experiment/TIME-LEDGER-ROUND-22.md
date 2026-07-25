# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Status: Round 22 closed; rejected warm-up preserved; repaired oracle output deferred
- Coding budget: `3600 s`
- Coding clock: stopped
- Coding stop-new-action boundary: `1011648.34 s`
- Coding hard-stop boundary: `1011768.34 s`
- Total coding charged: `2053.61 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Exempt experiment runtime: rejected Round 21 warm-up child `19.613806720 s`; repaired non-measured oracle background runtime unread and deferred
- Round start UTC: `2026-07-24T20:17:38Z`
- Round end UTC: `2026-07-24T20:57:25Z`
- Local round-start observation: `1007834.73 s`
- Local round-end observation: `1010221.95 s`
- Coding interval 1 start UTC: `2026-07-24T20:23:11Z`
- Coding interval 1 local monotonic start: `1008168.34 s`
- Coding interval 1 end UTC: `2026-07-24T20:57:25Z`
- Coding interval 1 local monotonic end: `1010221.95 s`
- Coding interval 1 elapsed: `2053.61 s`
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Pre-action backup: `backups/active-lakehouse-round-22-20260724`, 481 files, 17 megabytes, build output excluded
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 22 must create its pre-action backup before reading the corrected
runner's process state, log, evidence directories, artifacts, values, or exact
runtime. After backup, it may perform one collection. If the runner remains
active, Round 22 will not poll while idle and will continue paper and evidence
work.

Every TODO and milestone remains unchecked. The paper remains incomplete until
an admitted complete campaign supplies independently reproduced bindings, the
exact eight-page PDF is complete, and one unchanged PDF passes eight
consecutive qualifying reviews.

The required pre-action backup now exists. It predates every Round 22 read of
the corrected runner's process state, log, evidence directories, artifacts,
values, or runtime. Round 22 may perform one collection without idle polling.

Round 22 performed that single collection after observing the runner had
exited. The campaign produced one complete warm-up and zero timed records. Its
flow evidence contained only the registered S3 and Result Return peers, zero
capture drops, and zero rejected packets, but one post-window packet and one
boundary-ambiguous packet caused the mandatory capture and flow gates to
reject the warm-up. The complete remote evidence was copied without mutation
to `evidence/rejected-campaign-r09-round21-zero-records/final`; it supplies no
performance value and cannot be bound into the paper.

The admitted child process itself ran from analytical-client monotonic
`21741557764035860 ns` through `21741577377842580 ns`, or
`19.613806720 s`; the warm-up was then rejected by the flow gate before every
timed process. After a fail-closed execution-resource lifetime repair and local
tests, exactly one replacement non-measured oracle began at
`2026-07-24T20:41:25Z`, analytical-client monotonic `21743151.33 s`, as
background PID `11687`. Its state, log, output, value, and exact runtime remain
unread until Round 23 creates its pre-action backup.

Coding interval 1 stopped at `2026-07-24T20:57:25Z`, local monotonic
`1010221.95 s`, charging `2053.61 s`, below the independent `3600 s`
ceiling. The oracle remains background work; every TODO and milestone remains
unchecked and completed-PDF review remains `0/8`.
