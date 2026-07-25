# Final-Lineage Capture Ledger

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Capture phase: deployment
- Status: Round 25 closed; strict-lineage deployment complete; oracle handed off unread; exempt runtime pending next-round collection
- Start UTC: `2026-07-24T21:44:26Z`
- End UTC: `2026-07-24T21:48:19Z`
- Start monotonic time: `1013042.87 s`
- End monotonic time: `1013276.44 s`
- Total coding charged: `179.26 s`
- Exempt experiment runtime: pending exact value from Round 26 collection
- Background workload handed off: yes
- Background result access deferred to a later round: yes
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Coding budget: `3600 s`
- Coding clock: stopped at `2026-07-24T21:48:19Z`, local monotonic `1013276.44 s`
- Stop-new-work boundary: local monotonic `1016577.18 s`
- Hard-stop boundary: local monotonic `1016697.18 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Pre-action backup: `backups/active-lakehouse-round-25-20260724`, 501 files, 17 megabytes, completed before deployment
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 25 is the deployment phase of a new strict admitted lineage. It will
reinstall the exact repaired client and evidence releases on the already frozen
Control Plane client without recreating the Pod, restore the client's sole
packet-capture file capability without changing its bytes, reobserve the exact
Pod identity, and launch one uniquely identified non-measured oracle. No oracle
state, log, output, value, or runtime will be read in this launch round.

The numeric exempt-runtime field is current at round opening. If the oracle is
handed off, the closed ledger will mark the runtime as pending until the next
backed round performs its single collection and derives the exact value from
the oracle's own analytical-client monotonic timestamps. The ledger cannot be
used for capture finalization while that field is pending.

Every TODO and milestone remains unchecked. The paper remains incomplete and
final completed-PDF review remains `0/8`.

The exact repaired client and evidence releases were installed without
recreating either experiment Pod. The client content SHA-256 is
`08ff32990f768a4b40eb5ca91836ecbe712712697b334e3f960a25e68c2bbb66`
and carries only `cap_net_raw=ep`; the evidence release SHA-256 is
`e1523d61ba9644aa03bf9d168903983ac1a297576094a5be80cf32d6aa85fd0e`.
The exact client retained UID `92dc40f3-189c-4b06-a67e-69a628eb0783`, PodIP
`10.48.27.51`, the permitted Control Plane node, readiness, and zero restarts.
The exact storage runtime retained UID
`dba802d0-aab9-490a-9c80-de521c57ddfb`, PodIP `10.48.87.99`, the permitted A100
node, readiness, and zero restarts.

One new non-measured oracle `prefreeze-oracle-r09-v7-a01` started at
`2026-07-24T21:48:14Z`, analytical-client monotonic `21747159.99 s`, as PID
`24003`. Round 25 did not inspect its state, log, output, value, or runtime.
Round 25 stopped its coding interval after `179.26 s`, below the independent
`3600 s` ceiling.
