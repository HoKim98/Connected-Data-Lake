# Replacement-Lineage Oracle Collection Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Capture phase: replacement-lineage materialization
- Status: Round 34 closed; replacement oracle, opening, and zero-prefix freeze admitted; measurement pending
- Start UTC: `2026-07-24T23:41:19Z`
- Start monotonic time: `1020056.26 s`
- End UTC: `2026-07-24T23:47:05Z`
- End monotonic time: `1020402.41 s`
- Total coding charged: `241.49 s`
- Exempt experiment runtime: `0.00 s`
- Background workload handed off: no
- Background result access deferred to a later round: no
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Coding budget: `3600 s`
- Coding clock: interval 1 started at `2026-07-24T23:43:04Z`, local monotonic `1020160.92 s`, and stopped at `2026-07-24T23:47:05Z`, local monotonic `1020402.41 s`
- Stop-new-work boundary: local monotonic `1023640.92 s`
- Hard-stop boundary: local monotonic `1023760.92 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Pre-action backup: `backups/active-lakehouse-round-34-20260724`, 756 files, 48 megabytes, completed before every oracle process-state, log, output, value, or runtime read
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 34 created its mandatory backup before the first process-state, log,
output, value, or runtime read from oracle PID `45411`. It will collect the
oracle once after exit, require complete admission, and then prepare a fresh
opening and freeze for the replacement storage Pod. No measured workload or
performance binding is permitted before that new zero-prefix freeze.

The single oracle collection produced one atomically published admitted object
and an empty log. It binds 50 planned files, 1,300 ordered ranges, both new
direct endpoints, equal canonical results, and lossless strict flow
classification. Its SHA-256 is
`726f5842a1e19091faae5aee6a1d1ec54ca7fd5e74fa490ac0f8abd2ad4c683a`.
Round 34 started its coding clock before preparing the replacement template,
fresh opening, or active freeze.

The exact Control Plane client reobserved and probed the new direct S3 and
Result Return endpoints and atomically published a fresh opening at client
monotonic `21754181763349554`. The opening SHA-256 is
`4d2d3a928cbe6f18664471b7e91d506d491bdc5520ed7c513ae9440f3cfb46ff`.
The client then atomically published the replacement frozen configuration with
SHA-256
`db2e8e12c95a81139e24862871dc06802627070854628d36b51a199fe528c8a7`.
Local and remote bytes match for the config, opening, and oracle. Both
validators admit the exact 30-row run sheet at a contiguous zero-record prefix.
The prior local active root was moved recoverably to
`evidence/rejected-active-round29-after-storage-peer-repair`; no measured
workload was launched in Round 34.

Every TODO and milestone remains unchecked. The paper remains incomplete and
final completed-PDF review remains `0/8`.
