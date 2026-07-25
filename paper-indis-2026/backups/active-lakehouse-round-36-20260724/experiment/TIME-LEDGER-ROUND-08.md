# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, pre-registration revision `r08`
- Status: Round 08 closed; complete r08 campaign rejected
- Coding budget: `3600 s`
- Coding-dominant interval charged: `872.00 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Total coding charged: `872.00 s`
- Start UTC: `2026-07-24T15:26:02Z`
- End UTC: `2026-07-24T16:18:23Z`
- Local budget-clock start: `990339.11 s`
- Local round-close observation: `993479.61 s`
- Conservative coding-accounting cutoff: `991211.11 s`
- Local no-new-charged-action time: `993819.11 s`
- Local mandatory hard-stop time: `993939.11 s`
- Stop-buffer threshold: `3480 s`
- Hard stop: `3600 s`
- Active namespace: `indis26-lakehouse-q6-20260724-r08`
- Active PersistentVolumeClaim: `iceberg-q6-sf100-r08`
- Deferred r08 materialization collected: yes; admitted before measurement
- Background diagnostic output collected: no; deferred to Round 09
- Warm-up executed: yes --- W001--W009 individually admitted; W010 completed but failed `flow_guard`
- Recorded query executed: yes --- R001--R009 exist only inside the rejected campaign; R010 did not start
- Result binding produced: no
- Final PDF review count: `0/8`
- Disposition: complete r08 campaign rejected; no manuscript-eligible value

Every Kubernetes call names `/home/h/.kube/config` and explicitly selects the
`mobilex` context. The only permitted measurement roles remain exact Control
Plane client `00000000-0000-0000-0000-ac1f6bc7c432` and exact A100
storage-application host `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`. Desktop
nodes and every unlisted fallback are prohibited.

Round 08 is the first round permitted to inspect the r08 background
materialization launched at the end of Round 07. It may admit that result only
through the registered materialization gates. The rejected r05 campaign and
all its records remain immutable, isolated, and ineligible. This ledger is not
a task handoff; work continues across compliant round boundaries until one
unchanged completed eight-page PDF passes eight consecutive qualifying
PDF-only adversarial reviews.

Per the user's explicit 2026-07-24 clarification and guideline item 56,
experiment execution time is outside the one-hour coding budget. The paper,
evidence, and review round continues while an experiment runs; idle waiting is
not used as a substitute for manuscript work. Code writing, modification, and
debugging remain subject to the 3,600-second cumulative ceiling and will be
reconciled separately from experiment elapsed time.

The code charge is conservatively fixed at `872.00 s`, the continuous interval
from the Round 08 opening through the last evidenced contract and image-build
work at `2026-07-24T15:40:34Z`. Experiment execution, manuscript revision,
evidence preservation, and this closing record do not increase that code-only
charge. The later local clock is retained solely as the round-close observation;
the code charge remains below both registered coding thresholds.

W010 stopped the schedule before R010 because its packet record contained at
least one hidden unclassified frame. Capture was otherwise complete: reported
drops were zero and captured and processed packet counts were equal. Under the
registered fail-closed rule, that single warm-up failure rejects the complete
r08 campaign, including R001--R009. The complete remote evidence is retained at
`evidence/rejected-campaign-r08-flow-guard/`, and the byte-identical local
freeze is retained separately at
`evidence/rejected-local-freeze-r08-pre-sync/`. No performance value from
either location was read, analyzed, summarized, plotted, tabulated, or bound
to the manuscript.

A packet-level `tcpdump` diagnostic and a diagnostic oracle were launched in
the background at the end of Round 08. Neither output was collected or
interpreted in this round; both are deferred to Round 09. Manuscript and
blank-space work continued during experiment execution. The paper remains
incomplete, every TODO and milestone remains unchecked, and the final completed
PDF review count remains `0/8`.
