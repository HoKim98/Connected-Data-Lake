# INDIS 2026 Paper Milestones

Status values are `Satisfied`, `In progress`, or `Pending final audit`. Each guideline remains separate.

Active replacement-candidate reset (2026-07-22): G01--G51 are all `Pending final audit` until the physical campaign is complete, `main.tex` is replaced, an exact eight-page PDF is built, and the new PDF is audited. The inline `Satisfied` statements below are retained historical assertions for the retired PDF and do not qualify the replacement candidate. U01, U02, U04--U09, T01, and T02 remain the active user/terminal requirements. A final rewrite of this file will give every G01--G51 milestone an evidence-backed status for the replacement PDF before freeze.

## G01 — Expert readership

Satisfied. The paper uses the two predecessor architectures, their exact experimental topology, and verified primary systems literature.

## G02 — Scientific core claim

Satisfied. The core claim is bounded to which predecessor network and storage records are reported or not reported.

## G03 — Anticipated reviewer attacks

Satisfied. Scope, topology, novelty, physical-role, no-shared-instance, metric-boundary, and no-new-experiment attacks are addressed explicitly.

## G04 — Intuitive and readable writing

Satisfied. One summary figure and five evidence tables carry the main result, and the eight-page PDF has been read top-to-bottom.

## G05 — No claim beyond evidence

Satisfied in source. Unreported paths receive no derived byte count or percentage; roadmap terms are not treated as conformance rules.

## G06 — Paper rather than technical documentation

Satisfied in source. Implementation details are confined to a separate source-evidence report.

## G07 — No deceptive or meta-self-promotional prose

Satisfied. Claims distinguish architecture, published topology, measured result, and public-interface record.

## G08 — Restrained abbreviations

Satisfied. Abbreviations and source-defined labels were cross-checked against `NOMENCLATURE.md` and the rendered PDF.

## G09 — Visuals alone communicate the result

Satisfied. Figure 1 and Tables I–V expose the lineage, related boundary, environment, network records, and storage records.

## G10 — Visuals avoid prose-as-layout

Satisfied. Figure 1 uses predecessor roles and short edge labels and has no overlap or clipping in the rendered PDF.

## G11 — Concise abstract

Satisfied. The 291-word abstract follows problem, predecessor limit, approach, result, and bounded contribution.

## G12 — No reading instructions

Satisfied in source. Only a conventional one-sentence roadmap remains.

## G13 — Paragraph length

Satisfied. Paragraphs were checked as coherent units during the final top-to-bottom PDF reading.

## G14 — Abstract consistency and 250–300 words

Satisfied. The abstract is one paragraph and 291 words, and its statements match the body and conclusion.

## G15 — Concise sentences

Satisfied. Sentence length and punctuation were checked in the final rendered reading.

## G16 — Limit discussion serves claim defense

Satisfied in source. The paper states record boundaries rather than a generic Limitations section.

## G17 — Plain academic style

Satisfied. No aphoristic style appears in the final language audit.

## G18 — Follow-up independence and predecessor distinction

Satisfied in source. Section II separates Connectable readiness, Connected execution, and the cross-paper network/storage question.

## G19 — Short general section titles

Satisfied in source. Titles are Research Lineage, Related Work, Analysis Boundaries, Network Transfer Volume, Storage Placement, Discussion, and Conclusion.

## G20 — Foundational or integrated contribution stated

Satisfied in source. Introduction identifies a foundational contribution and disclaims an integrated mechanism.

## G21 — No unused implementation features

Satisfied in source. Only interfaces needed for ModelStorageBinding-to-invocation comparison appear.

## G22 — Avoid unnecessary abbreviations

Satisfied. Abbreviations are restricted by `NOMENCLATURE.md` and the final source/PDF audit.

## G23 — Top-to-bottom rendered-format review

Satisfied. All eight rendered pages were inspected from top to bottom.

## G24 — Self-reference uses “paper” consistently

Satisfied. Self-reference uses `paper`; other occurrences describe predecessor studies or immutable funding text.

## G25 — Detailed experimental environment

Satisfied in source. Table III preserves hardware, operating system, versions, licenses where published, transport parameters, workload, and controls.

## G26 — Venue-appropriate style

Satisfied. The final candidate uses the IEEE conference format and the eight-page INDIS workshop scope.

## G27 — Consistent terminology and numbered coins

Satisfied. B1–B3 and predecessor terms are governed by `NOMENCLATURE.md` and remain consistent in every section and visual.

## G28 — No difficult sentence in full reading

Satisfied. The final PDF was read in order and no materially difficult sentence remained.

## G29 — Tables fill their declared column width

Satisfied in source. Every table uses `tabularx` at `\columnwidth` or `\textwidth`.

## G30 — Academic terminology over technical jargon

Satisfied. Product details remain restricted to predecessor/cited-system roles and the published-environment table.

## G31 — No implementation detail in the paper

Satisfied in source. Source functions, files, crates, routes, and procedures do not appear in `main.tex`.

## G32 — Open-source link only in an introduction endnote

Satisfied by omission. The paper makes no public repository URL claim; frozen source evidence accompanies the submission.

## G33 — Nomenclature file complete

Satisfied. `NOMENCLATURE.md` was cross-checked against the final source and rendered PDF.

## G34 — First-use expansion of nonstandard terms

Satisfied. First-use expansions and source-defined unexpanded labels pass the final audit.

## G35 — Every visual defines its terms

Satisfied. Every visual caption defines its experimental coins, abbreviations, and units.

## G36 — Abstract order

Satisfied in source. Problem → predecessor limit → approach → core result → bounded contribution.

## G37 — Introduction lists proven contributions

Satisfied in source. Three bounded contributions are listed.

## G38 — One-paragraph predecessor distinction in introduction

Satisfied in source. The distinction paragraph points to Section II.

## G39 — Contributions stay within guarantee scope

Satisfied in source. No whole-fabric percentage or physical storage-node execution is claimed.

## G40 — Author, affiliation, funding, and formatting unchanged

Satisfied. The complete author, affiliation, corresponding-author, and funding block was compared before freeze and remains byte-preserved across the pre-final comparison, live source, frozen backup, and all eight round backups.

## G41 — No generic Limitations section

Satisfied in source. Published scope is incorporated where it constrains the claim.

## G42 — Clear simple evaluation and new approach

Satisfied. The approach separates the two predecessor records into the user-required network-transfer-volume and storage-placement questions and reuses the published B1–B3 evaluation without adding a benchmark.

## G43 — Evaluation purpose, hypothesis, result, and scope are sufficient

Satisfied. The paper states Connected’s source-defined central hypothesis and `in-storage-node` definition, then locates their evidence and falsifiers in the published figures and record criteria.

## G44 — Deconstruct rather than combine concepts

Satisfied in source. Network transfer volume and storage placement are separated instead of combined into an invented aggregate.

## G45 — Avoid sprawling component combinations

Satisfied in source. No new protocol or multi-component mechanism is proposed.

## G46 — Approach valuable without a new experiment

Satisfied in source. The paper’s value comes from the gap already exposed by the two predecessor records and topology.

## G47 — Any code is Rust under dependency restrictions

Satisfied by no code work. No code is written or modified.

## G48 — Scope is narrow and conclusions follow

Satisfied in source. Scope is the Connectable-to-Connected handoff in the published Group B topology.

## G49 — Practical experiment conditions

Satisfied—N/A to new work. No practical experiment is added; the published predecessor experiment is retained unchanged.

## G50 — Core claim attacks an assumption rather than combining common ideas

Satisfied in source. The paper separates Group B network transfer volume from the unreported Ceph-backed path and separates gateway execution from the storage node holding the data.

## G51 — No code or implementation detail in paper

Satisfied in source. Reproducibility locators are stored outside `main.tex` as evidence metadata.

## U01 — Git is permanently prohibited

Satisfied. No Git command, branch-changing action, staging action, or `.git` access is permitted or used.

## U02 — Connectable source basis is the master branch

Satisfied as a user-supplied fact. Only the currently materialized master working tree is read; no branch operation is performed.

## U03 — No new experiment or code work

Satisfied for the retired frozen candidate and superseded for the next candidate by U09. The completed eight-round record remains historically accurate, but it no longer constrains the newly requested experiment.

## U04 — Preserve the paper’s large structure and refine expressions

Satisfied from user instruction onward. Subsequent work is restricted to terminology, evidence, bibliography, page fit, and correctness repairs.

## U05 — Two 2026 predecessor papers control terminology

Satisfied. Title, abstract, questions, section results, figure, and conclusion use the two predecessor papers' terms.

## U06 — Broad related work and no duplicate novelty claim

Satisfied. Twenty-four verified primary references cover storage functions, query pushdown, disaggregation, state locality, and network–storage coordination without a duplicate novelty claim.

## U07 — INDIS 2026, network plus data, eight-page paper

In progress. The replacement draft centers the selected input source, two physical network links, and Connected's two-condition definition for INDIS 2026. It is not satisfied until the replacement PDF is exactly eight pages.

## U08 — Exact author and funding block

Satisfied. The author, affiliation, corresponding-author, and funding block matches the preserved comparison copy.

## U09 — Replace inherited experiment and analysis with a core-concept experiment

In progress. The next manuscript candidate must discard the inherited Group B reuse and documentary gap analysis as its experiment and result. It must instead evaluate the core Connectable-to-Connected concept directly, use predecessor-defined terminology and predicates, implement any new experiment only in Rust under `contrib/`, and preserve the paper's large structure wherever the replacement permits.

## T01 — Final PDF freeze

Pending final audit. The PDF at SHA-256 `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9` remains an immutable historical backup but was retired from submission consideration by U09. A replacement PDF must be built, audited, and frozen anew.

## T02 — Eight consecutive same-SHA PDF review rounds

Pending final audit. The prior eight-round sequence applies only to the retired PDF and cannot qualify the replacement candidate. The replacement PDF starts at 0/8 after its new SHA-256 freeze.

## T03 — Per-round code-time limit

Not satisfied under conservative combined-round accounting. The initial core-experiment implementation used 2,349 s and its repair used 1,292 s, totaling 3,641 s and exceeding the 3,600-s limit by 41 s. The earlier separate-round presentation is not used to claim compliance. The frozen repair artifact receives no further source-code modification; the violation is retained in `reports/core-experiment-code-time-cumulative-audit.md` and cannot be repaired retrospectively.

## Modification History

1. Retired and removed the previous manuscript’s reports, backups, artifacts, and build outputs; preserved only IEEE class/style files and immutable author/funding text.
2. Re-read both predecessor papers completely and fixed their terms, experimental endpoints, topology, explicit scope, and future directions.
3. Rebuilt `main.tex` around the predecessor’s network transfer volume and storage placement terms; removed holdouts, audit-framework notation, logical path sums, and 49.99%.
4. Added the Connected source-defined central hypothesis, `in-storage-node` definition, and five-step Ops-to-Dev handoff.
5. Recorded the user-supplied master-branch source basis without using Git or accessing `.git`.
6. Preserved the new manuscript’s large structure after the user instructed that only expressions and evidence should be refined.
7. Rebuilt `NOMENCLATURE.md` from predecessor terms and prohibited retired invented coins.
8. Replaced generic “serving contributor” language with the Connected terms “storage node that holds the data” and “storage node or replica supplying the input”; expanded first-use predecessor abbreviations.
9. Rebalanced the existing related-work, network, and storage tables without changing their content or role.
10. Replaced the obsolete “frozen snapshot” wording with the user-supplied master source tree and accompanying source-evidence report.
11. Added `SOURCE-EVIDENCE.md` with read-only producer/consumer boundaries, exact line locators, and per-file SHA-256 digests; no source or experiment was changed.
12. Rebuilt the bibliography from verified primary publications and corrected the Cloudburst author list and Pioli article number.
13. Refined current related-work evidence for Universal Predicate Pushdown, OffloadFS, RTSFaaS, Scalio, and hotspot-aware placement without adding a novelty claim.
14. Restricted the 99.978% reduction to Connected's stated Group B metric because its counter, interface, and link boundary are not reported.
15. Preserved the manuscript structure while shortening the abstract and aligning first-use terminology with the predecessor papers and cited system names.
16. Rebalanced the existing network-record table columns to remove two rendered overfull lines without changing its content.
17. Removed a forced bibliography page break so the unchanged eight-page paper uses its final pages continuously rather than leaving artificial blank space.
18. Corrected the Connected predecessor author's capitalization, completed the experimental-table unit definitions, and balanced the final reference columns without changing the paper structure.
19. Replaced an externally expanded RBD phrase with Connected's exact `Ceph RBD block device` label in the abstract, captions, and nomenclature.
20. Corrected Figure 1 to show Model--ModelStorageBinding--ModelStorage--Data Pond relations and separated the Group B total from the server--client flow.
21. Restored Connected's `independent but complementary`, eDMA, condition, metric, SHA-256, and five-step handoff wording.
22. Removed unsupported assertions that a three-replica configuration generates Group B replica traffic and retained only unreported storage-internal volume.
23. Replaced externally introduced RBD, WebAssembly-title, Pioli-article, and system-name formatting with source-aligned bibliography and caption wording.
24. Refined storage-node placement language to retain both Connected's architectural description and its published server/storage host roles.
25. Completed the nomenclature scopes, restored the abstract's required order, and reproduced Connected's socket, sampling, confidence-interval, and license-reporting environment without adding a new experiment.
26. Removed the obsolete reference-column trigger after the environment-table correction shifted the bibliography; this restores the eight-page layout without deleting evidence.
27. Completed the Group B table caption, millisecond unit definition, and storage-role wording after rendered first-use and scope checks.
28. Removed obsolete backups, reports, benchmark data, and rendered pages from the discarded manuscript so no old checksum or review record can contaminate the new freeze.
29. Increased Figure 1 row separation and repositioned its labels after the full-page visual audit found overlapping source terms.
30. Increased only the horizontal spacing between Figure 1 resources and separated its two cross-paper annotations; no wording, relation, or manuscript structure changed.
31. Completed predecessor-aligned first uses for infrastructure-operator, data-developer, Group B, and SmartNIC; extended the nomenclature scopes for Group B, Ceph, and the published Linux socket-option labels.
32. Removed two non-predecessor container labels from Figure 1, widened only the physical-node gaps to prevent edge-label overlap, and balanced the final reference columns at reference 14 while retaining eight pages and all content.
33. Applied the first PDF-only pre-freeze adjudication: removed any implication of an integrated operational instance, made the storage-supplier relation set-valued, bounded the inherited Group B metric, and named the source-evidence supplement.
34. Preserved the existing eight-section structure while returning the repaired candidate from nine pages to eight and keeping the abstract inside the 250--300-word range.
35. Corrected the evidence manifest from 12 to 18 cited public-interface files and added the six missing SHA-256 digests; all 18 locator paths and all 18 file hashes now match one-to-one.
36. Expanded SHA-256 at first use, extended its nomenclature scope, added the Connectable `cgroup` term, and replaced non-source `Ceph holder` and portability wording with predecessor-aligned expressions.
37. Renamed Table I's broad `Observed endpoint` column to `Published record`, required a co-referenced falsifier, made the metric-boundary association rule explicit, and restored the exact `Decentralized Page Group` label in Section VI-C.
38. Completed the final static and visual audit: eight pages, 291-word abstract, 24/24 citations, 18/18 evidence digests, embedded Type 1 fonts, exact author/funding block, and no visible clipping, overlap, or table overflow.
39. Completed two PDF-only pre-freeze reviews and independent adjudication on SHA-256 `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`; no valid Major Revision or Reject survived.
40. Froze the exact eight-page PDF at SHA-256 `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`; no further PDF-byte change is permitted without resetting the eight-round sequence.
41. Completed two independent PDF-only reviews and a separate finding-level adjudication in each of rounds 01–08 without changing the frozen PDF.
42. Added explicit all-eight-page inspection attestations to the applicable Reviewer A reports after fresh re-hashing and rendering; no finding, status, locator, verdict, manuscript source, or PDF byte changed.
43. Completed the final independent frozen static/visual audit: 8 pages, 291 abstract words, 24/24 citations, 18/18 source-evidence digests, 54/54 pre-terminal backup comparisons, and no static or visual blocker.
44. Completed the independent eight-round sequence audit: 16 reviewer reports, 8 adjudications, 8 round backups, 8 G01–G51 audits, 8 zero-second code ledgers, 147/147 finding-label mappings, and exactly 8 consecutive same-SHA counting rounds.
45. Captured the terminal manuscript, bibliography, nomenclature, source-evidence, milestone, and immutable PDF state in `backups/final/` after T02 completion.
46. Retired the frozen candidate from submission consideration after the user required a core-concept experiment and ordered the inherited experiment and documentary analysis discarded; reset T01 and T02 for a replacement candidate without altering the historical backup.
47. Froze the two-by-two physical campaign, exact input and result oracles, Rust release artifact, physical-role manifest, and forty-row schedule after two bounded code rounds; retained both code-time ledgers below the 3,600-second limit.
48. Completed four unmeasured qualification conditions. All Rust records were `pass-paper-grade`; retained q00's post-binary zsh-wrapper failure and repaired only the wrapper variable before the remaining qualifications.
49. Preserved a prelaunch measured-attempt allocation failure caused by an unavailable explicit zsh binary on G. No role or measurement started; the POSIX shell wrapper was used under a new attempt key without changing the binary, design, or frozen schedule row.
50. Completed the first measured crossover block with all four exact link-ledger identities and paper-grade endpoint, fingerprint, oracle, and conservation records.
51. Retained the external-validator error on the first co-located client-execution row. The validator had expected a network listener where the physical record correctly contained the local-file endpoint; the Rust row, qualification reference, role exits, completion marker, corrected validation, and postflight all agree, and the measurement was not rerun.
52. Re-read both predecessor papers and replaced unsupported integrated-handoff, exclusive-holder, execution-selector, remote-offloading, and stable-cache wording in the replacement draft and experiment design. H/G/C, the selected input supplier, both link ledgers, and the two-check classification are now explicitly present-paper operational terms.
53. Directly verified the cited related work and corrected Universal Predicate Pushdown, Fusion, hotspot-aware placement, the 2026 NVMe-over-Fabrics study, RTSFaaS, Duhu, AnyBlob, and Cloudburst descriptions. The novelty boundary now concedes prior storage-side execution, holder-aware dispatch, physical co-location, network-aware placement, and per-path observation.
54. Replaced the retired Group A/B and B1--B3 experiment coins in `NOMENCLATURE.md` with H, G, C, I, O, the two paper-defined directional ledgers, selected input supplier, and the operational classification; prohibited exclusive-holder and remote-gateway-offloading claims.
55. Corrected the replacement draft's research question so zero H-to-G payload is not confused with the conjunction of Connected's two source conditions; G-supplied client execution remains zero on H-to-G but false by supplier/executor identity.
56. Separated H's fixed role as the remote input-copy node from its conditional role as selected supplier, expanded every planned visual's experimental symbols and factor levels, and reconciled nomenclature scopes with their first uses.
57. Replaced procedure- and implementation-centered draft wording with experimental state, identity evidence, payload variables, correctness, and decision rules; removed the concrete `io_uring` API identifier without changing any predecessor relation, experiment condition, or measurement.
58. Fixed the post-campaign insertion rules so duration quantiles are computed from ten trials within each condition rather than from block medians, and so input framing and result framing cannot be conflated across the two physical links.
59. Recast the abstract's provenance evidence as source-host identity, local-input, fingerprint, and digest observations, and required both pre- and post-campaign input identity reads without asserting a controlled cache state.
60. Completed first-use and per-visual definitions for machine fingerprints, endpoint payload ledgers, operation-input payload, application framing, factor levels, classification states, EXT4, and complete crossover blocks; removed the temporary `candidate true` label.
61. Corrected the Table V caption's subject--verb agreement after the terminology expansion without changing its classification rule.
62. Re-audited both predecessor papers end to end and corrected six source attributions: Connected's evaluated filtering path, Connectable's CRD/Operator framework description, the separation of Data Pond Synchronization from storage synchronization, the present-paper status of the supplier mapping, the Figure 2 future-work labels, and the provisioning distinction in the conclusion.
63. Completed the predecessor-source recheck by restoring the exact eDMA abstraction name, placing Data Pond Synchronization in Connectable Figure 2's Connectable block, replacing `owned allocation` with exclusive dataset management, and bounding data operation offloading to Connected's storage-node-local eDMA path.
64. Separated Connected's general definition of data operation offloading from its evaluated log-filtering realization so the filtered-data return path is not generalized beyond the source.
65. Filled the non-result reproducibility fields from the frozen physical manifest: Rust and C-library versions, standard-library-only dependency boundary, transport framing and deadlines, disabled Nagle behavior, and exact experiment license.
66. Expanded every abbreviation and unit introduced by the completed Table III build/transport row in that table's caption and nomenclature.
67. Restored the exact SPDX license identifier from the frozen manifest in Table III.
68. Reconciled the preregistration narrative with the corrected two-check research question and H's conditional supplier role; the frozen factors, predictions, schedule, and decision rule were unchanged.
69. Removed the temporary `candidate true` and unconditional remote-supplier shorthand from the preregistration narrative while retaining the same expected classification.
70. Corrected active requirement U07 from the retired PDF's historical satisfaction to `In progress` for the replacement eight-page INDIS 2026 candidate.
71. Added the Connected-cited original Thunderbird study and Loghub publication, identified the exact frozen input as the Loghub Thunderbird supercomputer log, and recorded its research/academic-use distribution notice.
72. Defined the duration quartiles by exact order-statistic positions without mislabeling the post-freeze rule as preregistered, removed qualification from result evidence, added Cloudburst/Zhao et al./Duhu to the visual related-work summary, and eliminated the unexpanded RTSFaaS form.
73. Retired the circular true-cell question as the primary analysis after 14 of 40 scheduled rows had completed and recorded the timing transparently; retained the frozen roles, factors, schedule, executable, measurements, conservation identities, inclusion rules, and raw results unchanged.
74. Derived the replacement research question directly from Connected's same-node and no-additional-hop conditions plus Result Return: the primary repeated comparison now asks whether identical correct client-facing result payload can coexist with different supplier/executor and preceding-hop evidence.
75. Recast the two-check classification as a source-derived reference determination independent of `V(G→C)`, not a metric or proposition validated by factor assignments; made the G-executed within-block matched pair the falsifiable proposition.
76. Replaced present-experiment `co-located`/`remote` and `client-execution`/`gateway-execution` aliases with G-supplied/H-supplied and operation-executes-on-C/G wording while retaining legitimate predecessor and related-work placement language.
77. Preserved the existing title and eight-section manuscript structure after the user reiterated the minimal-change requirement; limited substantive replacement to the inherited experiment, results, and analysis, and retained Connectable/Connected source expressions in the remaining sections.
78. Bounded `V(H→G)` and `V(G→C)` to reconciled endpoint application payload rather than full network transfer volume, while retaining Connected's source term as the Section 5 title and stating the measurement boundary explicitly.
79. Consolidated the planned results visuals into one 2 × 2 payload-vector table and one compact source-condition table, and revised Figure 1 so every panel shows both fixed input copies, the selected supplier, the operation-execution machine, and both named link boundaries.
80. Replaced fingerprint-only physical identity prose with a campaign-boundary physical identity tuple reconciled to per-trial endpoints and protocol fingerprints, without claiming packet capture or fuller per-trial raw observations than the artifacts contain.
81. Separated Connected's literal “same node that holds the data” condition from the experiment's selected-instance mapping: because H and G both retain byte-identical copies, the two-check reference classification is explicitly not a Connected conformance judgment, while the observed H-to-G transfer provides topology-specific operational evidence for the no-additional-network-hop condition.
82. Replaced every remaining claim of satisfying or violating Connected's literal two conditions with outcomes of the present-paper selected-instance and preceding-transfer checks; defined positive `V(H→G)` as an endpoint transfer leg rather than an Internet Protocol hop count.
83. Renamed experimental `per-link` and `physical-link` measurements as named endpoint-transfer application-payload ledgers, because the campaign does not observe link-layer traffic, intermediate switches, retransmissions, or full network transfer volume.
84. Preserved the title, all eight major section names, and the one-figure/five-table float skeleton; removed the draft-only Section 2.3, Section 4.5, and four Discussion subheadings so the replacement maps onto the prior eight-page structure with minimal structural change.
85. Translated raw boolean classification fields into manuscript labels `both checks hold`, `one or more checks fail`, and `indeterminate` without changing the recorded decision rule; Table V now labels the selected input path rather than predecessor conformance.
86. Added direct Connected citations to its evaluated filtering path and provisioning distinction, restored the exact “without an additional network hop” wording, and bounded the eDMA/io_uring description to the paper-labeled local block-device path.
87. Completed an independent read-only audit of measured block 3 (t012–t015): all four schedule rows, placement-record identifiers, endpoint payload and framing conservation relations, input/result digests, reference classifications, role exits, validations, completion markers, and 66 listed artifact hashes passed; the audit retained the endpoint-only, no-packet-capture, no-result-body, and campaign-boundary evidence limits.
88. Re-audited the two core-experiment code-time ledgers under conservative combined-round accounting, recorded 3,641 s total and a 41-s violation of the 3,600-s limit, withdrew the separate-round compliance claim, and prohibited further source-code modification without altering the frozen experiment artifacts or measured records.
