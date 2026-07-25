# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Status: Round 15 closed; oracle and frozen configuration admitted; thirty-record output deferred
- Coding budget: `3600 s`
- Coding clock: stopped
- Total coding charged: `222.54 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Exempt experiment runtime: deferred unique prefreeze oracle; elapsed time and output unread
- Round start UTC: `2026-07-24T18:31:11Z`
- Round end UTC: `2026-07-24T18:36:57Z`
- Local round-start observation: `1001447.47 s`
- Local round-end observation: `1001793.81 s`
- Coding interval 1 start UTC: `2026-07-24T18:32:16Z`
- Coding interval 1 local monotonic start: `1001513.05 s`
- Coding interval 1 end UTC: `2026-07-24T18:35:59Z`
- Coding interval 1 local monotonic end: `1001735.59 s`
- Coding interval 1 elapsed: `222.54 s`
- Coding stop-new-action boundary: `1004993.05 s`
- Coding hard-stop boundary: `1005113.05 s`
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Deferred unique prefreeze oracle available: unknown; collection prohibited until the Round 15 pre-action backup exists
- Pre-action backup: `backups/active-lakehouse-round-15-20260724`, 434 files, 15 megabytes, build output excluded
- Warm-up executed: no
- Recorded query executed: no
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 15 must create its pre-action backup before reading the unique oracle's
process state, log, or output. If it is still running, Round 15 will not poll it
while idle and will continue manuscript and evidence work. If it succeeds, the
bound oracle may atomically publish the frozen configuration and authorize one
top-level thirty-record experiment invocation. Experiment runtime is exempt,
and all measurement output must remain unread until Round 16 opens and creates
its own pre-action backup.

Every TODO and milestone remains unchecked. The paper remains incomplete until
an admitted complete campaign supplies measured bindings, the exact eight-page
PDF is complete, and one unchanged PDF passes eight consecutive qualifying
reviews.

The required pre-action backup now exists. Round 15 may collect the unique
prefreeze oracle once. No process state, log, output, or result was read before
the backup completed.

The first permitted collection found the unique oracle complete and admitted.
It binds 50 planned files, 1,300 ordered ranges, equal DataFusion and Result
Return scalars, the exact client and storage PodIPs, `eth0` ifindex 304, and
both S3 and Result Return flows. Its strict version-three guard captured and
processed exactly 167,718 packets with zero drop, zero control packet, and zero
rejection. The exact remote artifact is 161,817 bytes with SHA-256
`6bf152a3ca15c14142cfbe4bf4e39139362d99ae8556e997c2fdd53d4404b296`.
Coding interval 1 begins before local collection, atomic frozen publication,
and any top-level measurement invocation.

The oracle was copied byte-identically into the local evidence root. The
publisher atomically created `FROZEN-CONFIG.json`; independent local and remote
validation both admit the same exact bytes with zero existing timed records.
The frozen configuration SHA-256 is
`2707577b1827c228d0273aceaf8a4508df210e9258691b10e3bf909bc29cc007`,
and the 50-line expected plan SHA-256 is
`418082666e3e1fc77d16668bd80b9f073e7560cc4a735658922e3394025d2156`.

At `2026-07-24T18:34:20Z`, the exact client observed monotonic
`21735526.51 s`. The immutable `round-15` invocation object uses this as its
start, `21739006.51 s` as stop-new-work, and `21739126.51 s` as hard stop. It
binds this already-open ledger before the top-level measurement runner starts.

At `2026-07-24T18:35:28Z` and local monotonic `1001705.13 s`, exactly one
top-level runner for all thirty registered rows was launched as background PID
`3451`. Its immutable round-evidence SHA-256 is
`b9fa62e8442c585465df29be35224d6b9cf1965a5d85f4e430d29fc7ecc8847d`.
Its status, log, raw artifacts, and every performance value remain unread in
Round 15 and may first be collected only after Round 16 opens and creates its
pre-action backup. Child experiment runtime is exempt from coding charge.

Coding interval 1 stopped at `2026-07-24T18:35:59Z` and local monotonic
`1001735.59 s`, charging `222.54 s`. The background runner does not consume
the coding allocation. No new charged action begins in Round 15.
