# Coding Ledger and Experiment-Run Register

- Campaign: `indis26-lakehouse-q6-edma-01`, planned pre-registration revision `r09`
- Status: Round 10 closed; no r09 campaign launched
- Coding budget: `3600 s`
- Coding clock: not started
- Total coding charged: `0.00 s`
- Experiment-run elapsed time charged to coding budget: `0.00 s`
- Round start UTC: `2026-07-24T16:42:36Z`
- Round end UTC: `2026-07-24T16:52:19Z`
- Local round-start observation: `994932.63 s`
- Local round-end observation: `995516.29 s`
- Coding stop-new-action boundary: to be fixed immediately before the first code action
- Coding hard-stop boundary: to be fixed immediately before the first code action
- Active Kubernetes configuration: `/home/h/.kube/config`
- Active Kubernetes context: `mobilex`
- Permitted client role: exact Control Plane node `00000000-0000-0000-0000-ac1f6bc7c432`
- Permitted storage-application role: exact A100 node `2faafb35-ff5c-03d8-1000-cb99fc9dfac0`
- Desktop nodes: prohibited
- Deferred paired link-layer diagnostic collected: yes; oracle admitted but host-veth capture contained zero packets
- Network-namespace packet diagnostic launched: yes; output collection deferred to Round 11
- Warm-up executed: no
- Recorded query executed: no
- Result binding produced: no
- Final completed-PDF review count: `0/8`

Round 10 may collect and analyze the paired link-layer diagnostic launched in
Round 09 only after the required pre-action backup exists. The diagnostic is
control evidence and is not a measured performance record. No Round 07 or
Round 08 performance value is eligible for reading, analysis, reporting, or
manuscript binding.

Experiment execution time is exempt from the one-hour coding budget. Code
writing, modification, and debugging under `contrib/` will start a separate
monotonic coding clock immediately before the first such action and stop at a
safe boundary before 3,600 cumulative seconds. Paper revision and read-only
evidence work do not consume that code budget. Work continues while background
experiments run.

The paper is incomplete until admitted measurements fill every result binding
and the exact eight-page PDF has no blank space. Every TODO and milestone is
unchecked, and the completed-PDF review count is `0/8`.

The Round 09 oracle ran for its complete control interval and was admitted, but
the simultaneous host-veth capture contained zero packets. The diagnostic
therefore identifies an invalid capture point rather than an absence of client
traffic. Round 10 started a replacement capture directly on `eth0` inside the
exact client's existing network namespace before launching another non-measured
oracle. Both processes run in the background, and neither output will be
collected or analyzed before Round 11.

Round 10 closed without starting the coding clock. Its code-writing,
modification, and debugging charge is `0.00 s`. Read-only source and rendered-
PDF audits found two remaining predecessor-extension phrases, six source-
expression corrections, and a rendered ordering defect in which Experimental
Design preceded the Related Work taxonomy table. The manuscript corrections
and a post-taxonomy float barrier now make the rendered taxonomy complete
before Experimental Design begins. The temporary result-free build remains
ineligible because its measured bindings are empty and its float-only page has
layout diagnostics. The network-namespace capture and diagnostic oracle remain
unopened background outputs for Round 11.
