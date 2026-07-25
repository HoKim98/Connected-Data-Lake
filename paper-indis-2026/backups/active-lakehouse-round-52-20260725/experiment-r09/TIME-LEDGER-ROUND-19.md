# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Status: Round 19 closed; IPv6 rejection identified; packet-identity capture and oracle output deferred
- Coding budget: `3600 s`
- Coding clock: stopped
- Total coding charged: `138.76 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Exempt experiment runtime: paired IPv6 packet-identity capture and version-four oracle; elapsed time and output unread
- Round start UTC: `2026-07-24T19:41:26Z`
- Round end UTC: `2026-07-24T19:44:26Z`
- Local round-start observation: `1005663.00 s`
- Local round-end observation: `1005843.10 s`
- Coding interval 1 start UTC: `2026-07-24T19:42:07Z`
- Coding interval 1 local monotonic start: `1005704.34 s`
- Coding interval 1 end UTC: `2026-07-24T19:44:26Z`
- Coding interval 1 local monotonic end: `1005843.10 s`
- Coding interval 1 elapsed: `138.76 s`
- Coding stop-new-action boundary: `1009184.34 s`
- Coding hard-stop boundary: `1009304.34 s`
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Deferred reason-reporting oracle available: rejected after backup; paired packet-identity capture and replacement oracle unread
- Pre-action backup: `backups/active-lakehouse-round-19-20260724`, 464 files, 16 megabytes, build output excluded
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 19 must create its pre-action backup before reading the reason-reporting
oracle's process state, log, output, artifacts, or values. If it is still
running, Round 19 will not poll it while idle and will continue manuscript
work. Any completed output is first admitted and analyzed in this round only
after the backup.

Every TODO and milestone remains unchecked. The paper remains incomplete until
an admitted complete campaign supplies measured bindings, the exact eight-page
PDF is complete, and one unchanged PDF passes eight consecutive qualifying
reviews.

The required pre-action backup now exists. Round 19 may collect the
reason-reporting oracle once. No process state, log, output, artifact, or value
was read before the backup completed. Coding interval 1 begins before that
collection and every subsequent repair or admission action.

The single permitted collection found the oracle exited without an artifact.
Its lossless guard captured 171,022 packets, processed all 171,022, classified
171,020 inside the window, and accounted for two post-window frames. The only
rejected in-window class is exactly one `ipv6-frame`; pre-window, ambiguous,
timestamp-error, and kernel-drop counts are all zero, and both required S3 and
Result Return endpoints are present. The log is preserved under
`evidence/rejected-prefreeze-oracle-r09-v6-a03` and is ineligible for every
performance use.

Round 19 launched one packet-identity capture in the exact client network
namespace and one oracle with globally unique identity
`prefreeze-oracle-r09-v6-a04`. The capture began at
`2026-07-24T19:44:03Z`; the oracle began at `2026-07-24T19:44:13Z`, client
monotonic `21739719.24 s`, as PID `1041`. Round 19 did not inspect either
process, log, capture file, oracle output, or value. Collection is deferred
until Round 20 opens and creates its required pre-action backup.

Coding interval 1 stopped at `2026-07-24T19:44:26Z` and local monotonic
`1005843.10 s`, charging `138.76 s`, below the independent code-only one-hour
ceiling. Background diagnostic and oracle runtime is exempt. Every milestone
and TODO remains unchecked, the paper remains incomplete, and final review
remains `0/8`.
