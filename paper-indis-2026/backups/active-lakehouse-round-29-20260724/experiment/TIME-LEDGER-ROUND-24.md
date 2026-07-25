# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r09`
- Status: Round 24 closed; pre-repair oracle rejected and preserved; repaired releases built but not deployed
- Coding budget: `3600 s`
- Coding clock: stopped at `2026-07-24T21:42:34Z`, local monotonic `1012931.03 s`
- Stop-new-work boundary: local monotonic `1016166.37 s`
- Hard-stop boundary: local monotonic `1016286.37 s`
- Total coding charged: `244.66 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Exempt experiment runtime: pre-repair oracle `prefreeze-oracle-r09-v6-a06`; output publication failed after workload execution, exact runtime absent, no value admitted
- Round start UTC: `2026-07-24T21:37:39Z`
- Round end UTC: `2026-07-24T21:42:34Z`
- Local round-start observation: `1012636.27 s`
- Local round-end observation: `1012931.03 s`
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Pre-action backup: `backups/active-lakehouse-round-24-20260724`, 498 files, 17 megabytes, completed before every oracle read
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 24 must create its pre-action backup before reading the `a06` process
state, log, output, artifact, value, or exact runtime. After backup it may
perform one collection. The oracle predates the repaired no-replace publisher
and cannot enter the final admitted lineage; its workload result is collected
only to preserve and close the rejected attempt. Round 24 may build the repaired
release but will not deploy it as the final lineage deployment.

Every TODO and milestone remains unchecked. The paper remains incomplete until
a new strict admitted lineage supplies the complete experiment, independently
reproduced bindings, the exact eight-page PDF, and eight consecutive qualifying
reviews of one unchanged PDF.

The mandatory backup preceded the single `a06` collection. The process exited
without its registered output object because the remote staging parent was
absent when the pre-repair publisher created its partial name. Its sole log is
preserved under `evidence/rejected-prefreeze-oracle-r09-v6-a06-pre-atomic`.
There is no performance value or exact runtime to bind, and the entire attempt
is outside the final admitted lineage.

The repaired release build completed without deployment. The client, evidence,
and analysis binaries have SHA-256 values
`08ff32990f768a4b40eb5ca91836ecbe712712697b334e3f960a25e68c2bbb66`,
`e1523d61ba9644aa03bf9d168903983ac1a297576094a5be80cf32d6aa85fd0e`,
and `860681eb73b6027da886d0bd5d105b0eb9fc59c0f86dfea9bb43692bc7d9f895`.
Round 24 stopped its coding interval after `244.66 s`, below the independent
`3600 s` ceiling.
