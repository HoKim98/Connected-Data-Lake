# Version-Ten Measurement Terminal-Collection Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Capture phase: terminal collection handoff
- Status: Round 46 closed; terminal capture and controller observation complete
- Start UTC: `2026-07-25T02:25:36Z`
- Start monotonic time: `1029912.80 s`
- End UTC: `2026-07-25T02:38:22Z`
- End monotonic time: `1030679.14 s`
- Total coding charged: `472.85 s`
- Exempt experiment runtime: `0.00 s`
- Background workload handed off: no
- Background result access deferred to a later round: no
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Coding budget: `3600 s`
- Coding clock: interval 1 started at `2026-07-25T02:30:29Z`, local monotonic `1030206.29 s`, and stopped at `2026-07-25T02:38:22Z`, local monotonic `1030679.14 s`; charged `472.85 s`; stop-new-work `1033686.29 s`; hard stop `1033806.29 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Pre-action backup: `backups/active-lakehouse-round-46-20260725`, 940 governing files, 62 megabytes, build output excluded
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 46 opened after Round 45 made its sole state observation and handed off
the still-active PID `7222` without reading output. No runner state or output
may be read before the mandatory backup exists. Every TODO and milestone
remains unchecked, the paper remains incomplete, and final review remains
`0/8`.

The mandatory backup contains 940 governing files totaling 62 megabytes and
predates every Round 46 runner state or output read and every later
modification.

The first controller-observation attempt failed closed before publishing either
observation. Round 46 started debugging interval 1 at
`2026-07-25T02:30:29Z`, local monotonic `1030206.29 s`, before inspecting the
observer's exact read-only Kubernetes request. Stop-new-work is
`1033686.29 s`; hard stop is `1033806.29 s`.

The observer repair derives the Rook namespace from the frozen StorageClass and
observes the sole Ceph cluster in that namespace. It validates the VersityGW
runtime image identity reported by the storage Pod. All 55 evidence tests pass.
The controller observation then published two immutable outputs with resource
SHA-256 `6a7e44ed120b0c15824a8a58bcd633e4cd7d4f39f6ef10646c1e967dab4bb92f`
and environment SHA-256
`dd059ac9a1bf8b400062cafcea61e8ac074078f40382ffb19e527993b6315e6c`.
Coding stopped at `2026-07-25T02:38:22Z`, local monotonic `1030679.14 s`,
charging `472.85 s`, below the independent 3,600-second ceiling. Capture and
controller observation are complete; analysis, result reporting, and graph
generation remain deferred to the next backed round. Every TODO and milestone
remains unchecked, the paper remains incomplete, and final review remains
`0/8`.

The closed ledgers, capture-round template, and controller observations were
transferred byte-exactly to the analytical client. The finalizer first failed
closed because the external pre-registration file was absent. After the exact
resolved pre-registration was transferred outside immutable evidence, the
same finalizer published `resource-final.json`, `environment-final.json`, and
`CAPTURE-ADMISSION.json` in that order. Their SHA-256 values are
`703a642fad5b151b67eb73591776ea20de78ca089529bc4f16964bf5209f94fb`,
`f2e7cbccecff1edbabe0517c9476b49a647859814157ba5c1370d963d6652f55`,
and `b88b4b9192b507c176bade8212cad2d438ecb15cf705d14c22acadd84e30c4f8`.
A four-file support bundle with manifest SHA-256
`423faba1e192114be2d677a7d74e701f89406c5a4340349746def36013dc4ce7`
was transferred and verified locally at `2026-07-25T02:42:57Z`. No statistic,
graph, result prose, or result binding was produced in Round 46.
