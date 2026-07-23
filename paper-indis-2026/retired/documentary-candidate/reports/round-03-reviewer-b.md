# Reviewer B — Hostile Review Round 03

Verified SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

For this round the PDF was reopened, re-hashed, freshly rendered, and read in PDF-page order 1–8. No overall verdict or score is provided.

## 51 numbered statuses

| # | Criterion | Status | Finding |
|---:|---|---|---|
| 1 | PDF hash | Accept | — |
| 2 | Rendered-page integrity | Accept | — |
| 3 | Title | Accept | — |
| 4 | Author block | Accept | — |
| 5 | Abstract motivation | Accept | — |
| 6 | Abstract result statement | Accept | — |
| 7 | Abstract density | Minor Revision | R3-H |
| 8 | Index terms | Accept | — |
| 9 | Introductory problem | Accept | — |
| 10 | Distinction between traffic and placement | Accept | — |
| 11 | Predecessor descriptions | Accept | — |
| 12 | Explicit questions | Accept | — |
| 13 | Co-reference falsifier | Minor Revision | R3-C |
| 14 | Network completeness definition | Accept | — |
| 15 | Storage completeness definition | Minor Revision | R3-C |
| 16 | Metric boundary treatment | Accept | — |
| 17 | Contribution list | Accept | — |
| 18 | Contribution originality | Major Revision | R3-D |
| 19 | Contribution consequence | Major Revision | R3-D |
| 20 | Bounded wording | Accept | — |
| 21 | Publication corpus statement | Accept | — |
| 22 | Source snapshot identification | Major Revision | R3-A |
| 23 | Eighteen-file inventory availability | Major Revision | R3-A |
| 24 | Supplement identification | Major Revision | R3-A |
| 25 | Search vocabulary | Major Revision | R3-B |
| 26 | Search execution details | Major Revision | R3-B |
| 27 | Visual inspection details | Minor Revision | R3-B |
| 28 | Identity-join unit of analysis | Major Revision | R3-C |
| 29 | Negative-entry auditability | Major Revision | R3-A–R3-C |
| 30 | False-negative control | Major Revision | R3-B |
| 31 | Related-work inclusion scope | Minor Revision | R3-G |
| 32 | Related-work coverage | Accept | — |
| 33 | Related-work thematic structure | Accept | — |
| 34 | Comparator superlative | Minor Revision | R3-G |
| 35 | Figure 1 visual structure | Accept | — |
| 36 | Figure 1 caption caveat | Accept | — |
| 37 | Table I column semantics | Minor Revision | R3-E |
| 38 | Table II organization | Accept | — |
| 39 | Table II selection support | Minor Revision | R3-G |
| 40 | Table III internal quantities | Minor Revision | R3-F |
| 41 | Table III controls summary | Accept | — |
| 42 | Table IV network synthesis | Accept | — |
| 43 | Table V absence synthesis | Major Revision | R3-A–R3-C |
| 44 | Unit conversion/arithmetic | Accept | — |
| 45 | Statistical restraint | Accept | — |
| 46 | Confidence-interval context | Minor Revision | R3-F |
| 47 | Separation of report from implementation | Accept | — |
| 48 | Limitations discussion | Major Revision | R3-B, R3-C |
| 49 | Conclusion calibration | Accept | — |
| 50 | Format | Accept | — |
| 51 | Readability | Minor Revision | R3-H |

## Non-Accept findings

- **R3-A — The audited source snapshot is not independently identifiable.** Locator: p.2 §I, supplement paragraph; p.4 §IV-A, first and second paragraphs; p.7 Table V. **Premise:** fixed digests prove identity only when the filenames, versions, and digest values are exposed or linked. **Failure chain:** the PDF says 18 files are fixed by hashes but prints neither the files nor hashes, and gives no repository revision, collection date, supplement citation, or stable locator. A later reader cannot tell which public-interface snapshot generated the final “not reported” row.

- **R3-B — The search has no measured recall or executable specification.** Locator: p.4 §IV-A, paragraph beginning “Full text and visuals”; following “Two passes” paragraph. **Premise:** a corpus-level absence needs either exhaustive schema traversal or a search procedure whose recall can be tested. **Counterexample:** `acting_set`, `primary`, `pgid`, `rx_bytes`, and `ifname` may express the sought relation while avoiding the printed nouns. Because case, stemming, query combinations, image reading, and seeded-positive tests are omitted, the PDF provides no reproducible reason that such a record would be found.

- **R3-C — “Co-referenced record” and the allowed join are underspecified.** Locator: p.2 §I, sentence beginning “An exact co-referenced record”; p.4 §IV-A, complete-storage relation; p.5 §IV-C, four followed elements. **Premise:** a falsifier must define whether evidence must be one physical record or may be a lossless join across records. **Counterexample:** an invocation record can link by immutable dataset ID to a binding record and by extent ID to a Ceph acting-set record. All required elements are co-referable but not in one record; the singular wording and undefined join keys leave its classification indeterminate.

- **R3-D — The paper does not establish the effect of its decomposition.** Locator: p.2 §I, contribution paragraph and “adds no controller…”; p.5 §V-B; p.6 §VI-C; p.8 §VIII. **Premise:** a research contribution should show what inference, design, or outcome changes because of the new result. **Failure chain:** the two record gaps are mapped to pre-existing roadmap terms, but no alternative architecture, measurement plan evaluation, or corrected performance conclusion is tested. The conclusion says the gaps identify needed evidence without demonstrating that collecting it changes either predecessor finding.

- **R3-E — Table I mixes directions with evidence requirements.** Locator: p.3 Table I, “Remaining Connected direction” column. **Premise:** a comparison column should use one semantic type. **Failure chain:** the first two cells name roadmap or future-system directions, while the cross-paper cell lists “Storage-path volume and dataset-state–storage-set relation,” which is an evidence requirement rather than a Connected direction. A reader cannot compare the rows on the stated dimension.

- **R3-F — Quantitative context is internally incomplete.** Locator: p.5 §IV-D; p.6 Table III “Storage” and “Workload and controls”; p.7 Table IV. **Premise:** reproduced quantities should reconcile under defined units and identify attached uncertainty. **Counterexample/failure chain:** 4 × 6 × 5.8 TB equals 139.2 TB, not the displayed 154-TB cluster; additionally, 95% intervals are invoked without identifying their variable or bounds. Both may reflect faithful predecessor labels, but the present table needs the reconciliation.

- **R3-G — Related-work selection is asserted rather than demonstrated.** Locator: p.3 §III opening; p.5 Table II caption “Closest related evidence.” **Premise:** a “closest” set needs a candidate universe and selection rule that another reviewer can replay. **Counterexample:** a provenance or observability system with invocation-to-device lineage may be closer to the record question than a device-performance paper; no search date, database, or exclusion list tests this alternative.

- **R3-H — Dense presentation hides the new material.** Locator: p.1 Abstract; p.5 Table II; p.6 Table III; p.7 Table IV. **Premise:** inherited facts, analysis rules, and new results should be visually separable. **Failure chain:** a 292-word bold abstract and three densely captioned tables give similar visual weight to all categories, making the genuinely new two-gap analysis difficult to isolate despite correct rendering.

## 12-element matrix

| Element | Status | Finding |
|---|---|---|
| Title | Accept | — |
| Abstract | Minor Revision | R3-H |
| Core claim | Major Revision | R3-A–R3-D |
| Contributions | Major Revision | R3-D |
| Hypotheses/questions | Minor Revision | R3-C |
| Method/evidence design | Major Revision | R3-A–R3-C |
| Controls/statistical judgment | Minor Revision | R3-F |
| Results | Major Revision | R3-A–R3-D |
| Related work | Minor Revision | R3-G |
| Conclusion | Accept | — |
| Format | Accept | — |
| Readability | Minor Revision | R3-H |
