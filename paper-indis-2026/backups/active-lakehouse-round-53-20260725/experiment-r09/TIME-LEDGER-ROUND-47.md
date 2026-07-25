# Version-Ten Admitted-Capture Analysis Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Capture phase: immutable analysis and manuscript result binding
- Status: Round 47 closed; registered complete gate rejected
- Start UTC: `2026-07-25T02:43:33Z`
- Start monotonic time: `1030989.84 s`
- End UTC: `2026-07-25T02:50:33Z`
- End monotonic time: `1031410.15 s`
- Total coding charged: `311.22 s`
- Exempt experiment runtime: `0.00 s`
- Background workload handed off: no
- Background result access deferred to a later round: no
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Coding budget: `3600 s`
- Coding clock: interval 1 started at `2026-07-25T02:45:22Z`, local monotonic `1031098.93 s`; stop-new-work `1034578.93 s`; hard stop `1034698.93 s`
- Coding clock: interval 1 stopped at `2026-07-25T02:50:33Z`, local monotonic `1031410.15 s`; charged `311.22 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Pre-action backup: `backups/active-lakehouse-round-47-20260725`, 1261 governing files, 117 megabytes, build output excluded
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 47 begins only after Round 46 sealed and locally verified the immutable
capture admission. No analysis output, result value, graph, or manuscript
binding may be produced before this round's mandatory backup exists. Every TODO
and milestone remains unchecked, the paper remains incomplete, and final
review remains `0/8`.

The mandatory backup contains 1,261 governing files totaling 117 megabytes and
predates every analysis output, performance-value read, graph, result binding,
and later modification.

The active local evidence root was completed byte-identically from the verified
capture. The first analysis attempt used a staging path and failed closed on
the required fixed `evidence/final` location without output. The second attempt
used the fixed root and failed closed because at least one reconstructed
statistical gate rejected the admitted measurements, again without output.
Started Round 47 debugging interval 1 at `2026-07-25T02:45:22Z`, local
monotonic `1031098.93 s`, before locating the rejecting registered gate.
Stop-new-work is `1034578.93 s`; hard stop is `1034698.93 s`. No result was
bound to the manuscript, every TODO and milestone remains unchecked, and final
review remains `0/8`.

The diagnostic analyzer retained fail-closed publication and exposed the
registered gate reconstruction in its error. Scalar, operation, traffic guard,
practical traffic, and practical elapsed-time gates passed. The core
serial-to-batch elapsed-time gate failed: the six paired differences had exact
one-sided probability `31/64 = 0.484375`, and the mean scheduling reduction was
`0.1922322815%`. The separately registered practical A-to-C comparison reduced
mean traffic by `99.9994490388%` and mean elapsed time by `67.9341196664%`, with
exact one-sided probability `1/64 = 0.015625` for each response. Because the
complete gate failed, the analyzer published no JSON, LaTeX, or bandwidth CSV,
and no value entered the manuscript. The round closed with `311.22 s` charged,
below its independent `3600 s` ceiling. Every TODO and milestone remains
unchecked and final review remains `0/8`.
