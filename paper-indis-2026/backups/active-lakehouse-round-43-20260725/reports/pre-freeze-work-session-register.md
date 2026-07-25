# Pre-Freeze Charged Work-Session Register

This register distinguishes charged pre-freeze work from post-freeze PDF review
attempts. Rows through Round 07 retain their contemporaneous combined-work
accounting. Beginning with Round 08, each round receives an independent
`3600 s` code-only allocation: code writing, modification, and debugging are
charged, while experiment execution elapsed time is exempt. A background
workload may continue without polling after a recorded handoff, while result
access is deferred to the next round. These sessions do not evaluate or count
a frozen PDF. Every round remains visible even when its scientific result was
discarded.

| Session | Charged seconds | Disposition | Governing ledger |
|---|---:|---|---|
| `indis26-core-oneblock-02` | 2551 | Discarded from active paper | `experiments/core-concept-physical/indis26-core-oneblock-02/TIME-LEDGER.md` |
| `indis26-sync-transition-03` | 1764 | Discarded from active paper | `experiments/core-concept-physical/indis26-sync-transition-03/TIME-LEDGER.md` |
| `indis26-bandwidth-01` | 1093 | Failed frozen predicate; discarded | `experiments/core-concept-physical/indis26-bandwidth-01/TIME-LEDGER.md` |
| `indis26-bandwidth-02` | 855 | Failed record schema; discarded | `experiments/core-concept-physical/indis26-bandwidth-02/TIME-LEDGER.md` |
| `indis26-bandwidth-03` | 622 | Stopped by superseding user instruction; discarded | `experiments/core-concept-physical/indis26-bandwidth-03/TIME-LEDGER.md` |
| `indis26-native-s3-preflight-01` | 77.81 | Build feasibility only; no result | `experiments/indis26-native-s3-preflight-01/TIME-LEDGER.md` |
| `indis26-native-s3-build-repair-01` | 260 | Rust build repair only; no workload | `experiments/indis26-native-s3-build-repair-01/TIME-LEDGER.md` |
| `indis26-native-s3-source-parity-01` | 100 | Same-source build validation only; no workload | `experiments/indis26-native-s3-source-parity-01/TIME-LEDGER.md` |
| `indis26-native-s3-access-discovery-02` | 281 | Read-only access discovery; no legitimate kubeconfig | `experiments/indis26-native-s3-access-discovery-02/TIME-LEDGER.md` |
| `indis26-native-s3-analysis-tool-01` | 1077 | Dependency-free Rust analysis tool; no workload | `experiments/indis26-native-s3-analysis-tool-01/TIME-LEDGER.md` |
| `indis26-native-s3-analysis-contract-repair-01` | 173 | Rust decision-token repair; no workload | `experiments/indis26-native-s3-analysis-contract-repair-01/TIME-LEDGER.md` |
| `indis26-native-s3-parser-contract-repair-01` | 47 | Rust trailing-row contract repair; no workload | `experiments/indis26-native-s3-parser-contract-repair-01/TIME-LEDGER.md` |
| `indis26-native-s3-edma-01` | 0 | Retired before start; no result | `experiments/indis26-native-s3-edma-01/TIME-LEDGER.md` |
| `indis26-lakehouse-q6-edma-01-round-01` | 2751.42 | Source and local functional validation only; no performance result | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER.md` |
| `indis26-lakehouse-q6-edma-01-round-02` | 2377.32 | Background materialization launched; result deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-02.md` |
| `indis26-lakehouse-q6-edma-01-round-03` | 3297.00 | Prior background rejected; replacement launched; no result | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-03.md` |
| `indis26-lakehouse-q6-edma-01-round-04` | 3054.41 | Empty-volume false positive rejected; replacement launched; source synchronization carried forward | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-04.md` |
| `indis26-lakehouse-q6-edma-01-round-05` | 1455.25 | Prior background rejected; new r05 claim and materialization launched; source, contract, and client image gates passed; result deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-05.md` |
| `indis26-lakehouse-q6-edma-01-round-06` | 2102.92 | Materialization, final deployment, opening, oracle, and immutable freeze admitted; no warm-up or timed record | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-06.md` |
| `indis26-lakehouse-q6-edma-01-round-07` | 2059.56 | Complete r05 campaign rejected by W003 packet-capture guard; all values preserved but ineligible; r08 new-volume materialization launched and result deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-07.md` |
| `indis26-lakehouse-q6-edma-01-round-08` | 872.00 | Code-only charge; complete r08 campaign rejected by W010 hidden unclassified flow; R001--R009 ineligible; diagnostic outputs deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-08.md` |
| `indis26-lakehouse-q6-edma-01-round-09` | 0.00 | No code work; taxonomy-only paper revision; paired control diagnostic launched and output deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-09.md` |
| `indis26-lakehouse-q6-edma-01-round-10` | 0.00 | No code work; predecessor expressions and rendered taxonomy order repaired; network-namespace diagnostic output deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-10.md` |
| `indis26-lakehouse-q6-edma-01-round-11` | 1570.29 | Strict flow v3 integrated and tested; r09 isolated resources created; A100 materialization launched with all output deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-11.md` |
| `indis26-lakehouse-q6-edma-01-round-12` | 2323.74 | r09 materialization and final topology admitted; prefreeze oracle launched with all output deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-12.md` |
| `indis26-lakehouse-q6-edma-01-round-13` | 1159.68 | failed oracle rejected; capture finalization repaired; replacement client admitted and oracle output deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-13.md` |
| `indis26-lakehouse-q6-edma-01-round-14` | 171.14 | duplicate immutable observer identity rejected; unique non-measured oracle output deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-14.md` |
| `indis26-lakehouse-q6-edma-01-round-15` | 222.54 | unique oracle and atomic freeze admitted; thirty-record runner launched with all output deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-15.md` |
| `indis26-lakehouse-q6-edma-01-round-16` | 3006.13 | first warm-up rejected; version-four timestamp-bound capture admitted by source gates; unique oracle output deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-16.md` |
| `indis26-lakehouse-q6-edma-01-round-17` | 143.77 | first version-four oracle rejected one unrelated packet with zero loss; unique replacement oracle output deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-17.md` |
| `indis26-lakehouse-q6-edma-01-round-18` | 327.94 | repeated lossless rejection preserved; rejection-reason evidence added and unique oracle output deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-18.md` |
| `indis26-lakehouse-q6-edma-01-round-19` | 138.76 | deterministic IPv6 rejection identified; paired packet-identity capture and unique oracle output deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-19.md` |
| `indis26-lakehouse-q6-edma-01-round-20` | 1331.06 | version-four oracle admitted and frozen; thirty-record runner launched; all output and exact exempt runtime deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-20.md` |
| `indis26-lakehouse-q6-edma-01-round-21` | 236.65 | empty failed launch preserved; corrected thirty-record runner launched; all output and exact exempt runtime deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-21.md` |
| `indis26-lakehouse-q6-edma-01-round-22` | 2053.61 | corrected warm-up rejected before timed records; boundary lifetime repaired; independent reproducer and finalizer implemented; replacement oracle output deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-22.md` |
| `indis26-lakehouse-q6-edma-01-round-23` | 2215.16 | two pre-repair oracles rejected; atomic publishers, strict ledger validation, finalizer, and independent reproduction repaired; no value admitted | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-23.md` |
| `indis26-lakehouse-q6-edma-01-round-24` | 244.66 | pre-repair oracle closed without output; exact repaired releases built but not deployed; no value admitted | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-24.md` |
| `indis26-lakehouse-q6-edma-01-round-25` | 179.26 | final-lineage deployment completed without Pod recreation; unique atomic-publisher oracle launched; exact runtime finalized by backed Round 26; no performance result | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-25.md` |
| `indis26-lakehouse-q6-edma-01-round-26` | 0.00 | strict-lineage oracle collected and admitted after backup; launch-round exempt runtime finalized; diagnostic frozen-config compatibility validated; no performance result | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-26.md` |
| `indis26-lakehouse-q6-edma-01-round-27` | 867.03 | fail-closed opening publisher implemented and tested; exact resources and direct 100G route reobserved; fresh client-clock opening admitted; no active freeze or performance result | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-27.md` |
| `indis26-lakehouse-q6-edma-01-round-28` | 0.00 | predecessor roots preserved; fresh strict-lineage configuration atomically published and validated at zero-record prefix; no measured workload or performance result | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-28.md` |
| `indis26-lakehouse-q6-edma-01-round-29` | 290.53 | sole rejected observer-name collision preserved and cleared; immutable invocation published; runner stopped after the 12-row core prefix; incomplete campaign rejected by backed Round 30; exact experiment runtime finalized separately | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-29.md` |
| `indis26-lakehouse-q6-edma-01-round-30` | 0.00 | one post-window process-state check and collection; 12-row core prefix preserved as rejected evidence; no analysis, result binding, or code work | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-30.md` |
| `indis26-lakehouse-q6-edma-01-round-31` | 584.50 | warm-up failure propagation repaired and tested; exact diagnostic runner deployed; isolated W013 diagnostic handed off unread | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-31.md` |
| `indis26-lakehouse-q6-edma-01-round-32` | 64.14 | first W013 diagnostic collected without a performance artifact; stale observer state cleared; replacement diagnostic handed off unread | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-32.md` |
| `indis26-lakehouse-q6-edma-01-round-33` | 785.16 | replacement W013 failure collected; S3 readiness and IPv4-mapped peer interference repaired on a new exact-A100 Pod; non-measured oracle handed off unread | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-33.md` |
| `indis26-lakehouse-q6-edma-01-round-34` | 241.49 | replacement oracle collected and admitted; fresh direct opening and zero-prefix frozen configuration atomically published and validated | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-34.md` |
| `indis26-lakehouse-q6-edma-01-round-35` | 64.30 | replacement zero-prefix lineage revalidated; immutable invocation published; one 30-row runner handed off with every result read deferred | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-35.md` |
| `indis26-lakehouse-q6-edma-01-round-36` | 0.00 | handed-off runner checked and collected once; 19-row prefix rejected after one IPv6 frame invalidated warm-up W020; no analysis, binding, or code work | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-36.md` |
| `indis26-lakehouse-q6-edma-01-round-37` | 1093.30 | forbidden-sysctl and capacity probes closed; stale rejected client safely replaced; exact-node inbound/outbound IPv6 diagnostic and non-measured Q6 oracle handed off unread | `experiments/indis26-lakehouse-q6-edma-01/TIME-LEDGER-ROUND-37.md` |

Every closed session is below its applicable `3600 s` ceiling. The active
manuscript admits no result from any discarded experiment or from any build,
access, or analysis-tool session. Only a successful complete
`indis26-lakehouse-q6-edma-01` matrix may create manuscript result bindings.

The independent charged-work-session auditor named in the mechanical pre-freeze
gate must verify every governing ledger, its corresponding numbered
modification-history entries, the absence of hidden coding, build, deployment,
workload, or analysis time, and the stated disposition. The completed audit must
be stored as `paper-indis-2026/reports/pre-freeze-work-session-audit.md`; its
SHA-256 and `Pass` result are mandatory freeze-gate inputs. That audit remains
pending while the active campaign has no admissible measured record.
