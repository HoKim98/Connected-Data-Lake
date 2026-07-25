# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Status: Round 21 closed; failed launch preserved; corrected thirty-record campaign handed off with output unread
- Coding budget: `3600 s`
- Coding clock: stopped
- Total coding charged: `236.65 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Exempt experiment runtime: deferred Round 20 campaign; status, log, artifacts, values, and runtime unread
- Round start UTC: `2026-07-24T20:09:33Z`
- Round end UTC: `2026-07-24T20:15:02Z`
- Start UTC: `2026-07-24T20:09:33Z`
- End UTC: `2026-07-24T20:15:02Z`
- Local round-start observation: `1007350.26 s`
- Local round-end observation: `1007679.04 s`
- Start monotonic time: `1007350.26 s`
- End monotonic time: `1007679.04 s`
- Coding interval 1 start UTC: `2026-07-24T20:11:05Z`
- Coding interval 1 local monotonic start: `1007442.39 s`
- Coding interval 1 end UTC: `2026-07-24T20:15:02Z`
- Coding interval 1 local monotonic end: `1007679.04 s`
- Coding interval 1 elapsed: `236.65 s`
- Coding stop-new-action boundary: `1010922.39 s`
- Coding hard-stop boundary: `1011042.39 s`
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Pre-action backup: `backups/active-lakehouse-round-21-20260724`, 475 files, 17 megabytes, build output excluded
- Result binding produced: no
- Final completed-PDF review count: `0/8`
- Background workload handed off: yes
- Background result access deferred to a later round: yes

Round 21 must create its pre-action backup before reading the deferred runner's
process state, log, evidence directories, artifacts, values, or exact runtime.
After backup, it may perform one collection. If the runner remains active,
Round 21 will not poll while idle and will continue paper and evidence work.

Every TODO and milestone remains unchecked. The paper remains incomplete until
an admitted complete campaign supplies independently reproduced bindings, the
exact eight-page PDF is complete, and one unchanged PDF passes eight
consecutive qualifying reviews.

The required pre-action backup now exists. It predates every Round 21 read of
the deferred runner's process state, log, evidence directories, artifacts,
values, or runtime. Round 21 may now perform one collection without idle
polling.

The single deferred collection found that the top-level runner had exited
before any warm-up or timed process because its invocation contained one
unsupported command-line option. The final evidence root still contains zero
raw, warm-up, and flow JSON records, so no performance value exists. Coding
interval 1 begins before preserving that failed launch and creating a corrected
Round 21 invocation.

The failed Round 20 log and immutable invocation were preserved under
`evidence/rejected-campaign-r09-round20-cli`. Because that launch created no
warm-up, flow, or raw record, its unused invocation object was moved out of the
active final root without changing its bytes. A new Round 21 invocation binds
the client-clock start `21741457.00 s`, stop-new-work `21744937.00 s`, and hard
stop `21745057.00 s` and is byte-identical locally and in the exact client.

The exact client and storage pod UIDs, permitted nodes, PodIPs, volume
isolation, and zero restart counts remained unchanged. Exactly one corrected
top-level runner for all 30 rows was launched as background PID `6811` by
`2026-07-24T20:15:02Z`. Round 21 does not inspect its state, log, artifacts,
values, or runtime. Collection is deferred until Round 22 opens and creates its
mandatory pre-action backup.

Coding interval 1 stopped at `2026-07-24T20:15:02Z` and local monotonic
`1007679.04 s`, charging `236.65 s`, below the independent 3,600-second
code-only ceiling. The corrected campaign remains exempt and unread. Every
milestone and TODO remains unchecked and final review remains `0/8`.
