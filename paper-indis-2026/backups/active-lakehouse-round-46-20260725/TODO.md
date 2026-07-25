# INDIS 2026 Active TODO

## Source and scope

- [ ] Read `PAPER-GUIDELINE.md` from the first line through the termination conditions.
- [ ] Re-read the revised 63-line guideline and record its abbreviation, provability, performance-decomposition or improvement, and hash-value prohibitions before manuscript action.
- [ ] Apply every guideline item except item 46, which the user explicitly excluded for this paper.
- [ ] Read the supplied Connectable Data Lake and Connected Data Lake papers.
- [ ] Fix the research question to a practical Dev-supplied data operation offloaded through Connected's Wasm and eDMA path within provisioned storage while the physical storage space remains fixed.
- [ ] Preserve the author and funding block, eight-section structure, one main figure, and five tables; use a self-contained title with no predecessor-differentiation claim.
- [ ] Replace every synthesized boundary term with the predecessors' expressions: Ops-centric base layer, infrastructure-provisioning layer, physical and logical orchestration, storage provisioning, physical storage space, Dev-centric programmable layer, provisioned storage, data operation offloading, Result Return, throughput, and bandwidth.

## Manuscript

- [ ] Remove code, crate, command, digest, log, deployment, debugging, and implementation-result material from the manuscript.
- [ ] Replace every nonmeasurement binding and remove every non-submission marker before building the submission PDF.
- [ ] Keep the main result section on network acceleration for a practical open-source data-lake or lakehouse operation.
- [ ] Shorten every figure and table title while retaining only the definitions required for independent reading.
- [ ] State the Connectable--Connected distinction with the papers' wording: the layers operate independently but form a complementary relationship.
- [ ] Frame the primary hypothesis as compute-pulls-data versus batch-eDMA storage-node execution for joint traffic and elapsed-time acceleration, and frame the disjoint serial-versus-batch schedule only in Connected's bottleneck-aware scheduling direction.
- [ ] Remove avoidable abbreviations from every visual while keeping each caption concise and independently readable.
- [ ] Fill all eight pages with substantive paper content and permit no intentional blank region, empty result visual, empty table, or empty section in the final PDF.
- [ ] Delete or citation-bound field-wide claims that are difficult to prove.
- [ ] Make every paper component serve the practical offloading acceleration claim; retain storage provisioning as the fixed Ops control.
- [ ] Remove network-driver and firmware identifiers from every manuscript visual and paragraph.
- [ ] Keep standard forms such as S3, GET, HTTP, TCP, and TLS unexpanded in the manuscript.
- [ ] Make the abstract self-contained for readers who know neither predecessor.
- [ ] Explain eDMA as Connected's abstraction layer between a Wasm storage application and flexible host input/output backends in both the abstract and introduction.
- [ ] Frame the abstract from the standard controlled network-performance problem, not project chronology.
- [ ] Rebuild the existing lineage section as a standalone Background section for readers unfamiliar with both predecessors.
- [ ] Attribute and explain Connected's Ops–Dev dual-layer separation as the background contribution enabling the present network experiment.
- [ ] Make the Background section complete and accessible for workshop readers.
- [ ] Keep significance tests, p-values, corrected thresholds, and effect-size statistics out of the abstract.
- [ ] Remove defensive limitation, missing-capability, reviewer-response, and outlier-analysis narratives from the paper.
- [ ] Present a direct counter-hypothesis and knowledge contribution rather than self-defense or technical documentation.
- [ ] Confine every distinction from existing research to a network-and-storage taxonomy in Related Work; remove comparison, boundary, defense, and limitation language from every other section.
- [ ] Explain Connected's two foundations: Dev–Ops separation and high-performance Wasm+eDMA offloading.
- [ ] Ground the workload in an Apache Iceberg table backed by Parquet, an official analytical-engine integration, and the filtering–projection–aggregation structure of TPC-H Query 6.
- [ ] Ground the experimental question in Connected Section IX-A's explicit input/output-versus-computing follow-up instead of presenting lakehouse pushdown itself as new.
- [ ] Characterize Apache DataFusion only as a recognizable open-source Rust reference engine; do not claim that it is the most widely deployed lakehouse engine.
- [ ] Restrict every claim to the measured workload, scale, network traffic, bandwidth trace, and end-to-end elapsed-time results.

## Experiment

- [ ] Use only `/home/h/.kube/config` with the explicitly selected `mobilex` context; read or use no other kubeconfig or context.
- [ ] Verify namespace and PersistentVolumeClaim creation authorization through that exact kubeconfig and context without exposing credentials.
- [ ] Discover the actual node labels through `mobilex` and constrain every workload to exact admitted A100, A10, storage, or same-rack Control Plane hosts.
- [ ] Fail closed against every desktop node; never schedule a preparation, measurement, or analysis workload there.
- [ ] Keep every implementation artifact under `contrib/`.
- [ ] Record the UTC and monotonic start immediately before the first charged experiment action.
- [ ] Create only a new isolated namespace and a new experiment-only PVC.
- [ ] Retire the native-Rust S3 campaign and pre-register the practical columnar data-operation offloading campaign.
- [ ] Freeze TPC-H scale factor 100, the Query 6 parameter values and exact decimal result semantics, the Iceberg snapshot and plan, and the Parquet layout and pruning settings before measurement.
- [ ] Run a two-path core experiment for serial versus batch asynchronous eDMA scheduling and a separate three-path practical validation over the same provisioned dataset and network path.
- [ ] Use six alternating two-path core cycles with 12 records and six practical cycles containing each three-condition order exactly once with 18 records; share, replace, omit, or repeat no record between the two schedules.
- [ ] Keep each round's cumulative code writing, modification, and debugging within 3,600 seconds; experiment execution time is exempt while manuscript and evidence work continues instead of waiting.
- [ ] Permit a launched background experiment to overlap manuscript writing, but defer all result collection, reporting, analysis, and binding until the next round.
- [ ] Stop new coding by the registered coding boundary and hand off unfinished coding safely while an already running experiment may continue independently.
- [ ] Reject the complete campaign if any registered cell, validation, order, response, or availability gate fails.
- [ ] Apply the separate core completion-time gate and the joint practical traffic-and-elapsed-time gate to their disjoint records.
- [ ] Preserve every rejected r07, r08, and superseded r09 flow, warm-up, raw, oracle, and configuration artifact as immutable rejected-campaign evidence.
- [ ] Reconcile every rejected-campaign ledger, session register, opening-gate record, and milestone history with its rejected disposition.
- [ ] Prevent unrelated IPv6 frames from entering the exact client measurement interface before publishing the next opening, freeze, or invocation.
- [ ] Admit only the registered r09 revision, new namespace, new PVC, new freeze, strict version-four flow guard, and complete thirty-record schedule.
- [ ] Apply the strict version-four kernel-timestamp packet classification to the complete non-measured prefreeze oracle exchange before any warm-up.
- [ ] Bind a confined immutable prefreeze-oracle artifact to the frozen configuration and make both independent validators reject an absent, tampered, or mismatched oracle.
- [ ] Resolve and freeze the exact r09 client and runtime pod identities, direct endpoints, client counter interface, route, materialization, and resource isolation before the oracle.
- [ ] Bind exactly one admitted non-measured oracle to the final replacement lineage, publish its fresh opening and immutable replacement freeze, and verify byte-identical evidence inside the exact client before the first warm-up.
- [ ] Execute all 30 r09 records in their pre-registered order without reading or analyzing a background result until the next round.
- [ ] Bind no rejected r07, r08, or superseded r09 performance value to the manuscript.

## Results and figure

- [ ] Bind only independently reproduced network-bandwidth traces, transferred traffic, and end-to-end elapsed-time values.
- [ ] Make the practical validation's comparative network-bandwidth timeline the paper's main visual; exclude core records, compute traffic from exact experiment-boundary counter tuples, and build the mean trace from fixed-grid, overlap-weighted, zero-padded 100-millisecond samples.
- [ ] Report network-traffic reduction and end-to-end elapsed-time reduction as the joint primary performance improvement.
- [ ] Replace the result table with measured practical-workload values and a concise title.
- [ ] Rewrite the abstract, analysis, discussion, and conclusion around the measured Wasm+eDMA offloading acceleration.

## Completion

- [ ] Continue automatically across internal one-hour rounds; a round boundary is not a task handoff or termination condition.
- [ ] Reconcile every affected milestone after each current pre-result edit.
- [ ] Close every milestone after measurement, result binding, PDF inspection, freeze, and eight-review completion.
- [ ] Compile exactly eight pages and check all compiler diagnostics.
- [ ] Verify visually that the exact eight-page PDF contains no artificially created blank space on any page.
- [ ] Read the rendered PDF from the title through the references and inspect every page visually.
- [ ] Freeze the final PDF by SHA-256.
- [ ] Run eight consecutive independent PDF-only adversarial review rounds on the identical SHA-256 PDF.
- [ ] Stop only after all eight rounds contain no valid `Major Revision` or `Reject`.
- [ ] Treat eight consecutive reviews as a termination condition only after the paper is substantively complete; an incomplete paper can never terminate the task regardless of review count.

## Permanent constraints

- [ ] Do not use Git, staging, branch operations, or `.git` content.
- [ ] Do not ask the user to choose the research question or experimental direction.
- [ ] Do not fabricate measurements or decisions.
- [ ] Keep every active milestone and TODO item unchecked until the completed candidate satisfies all active milestones.
