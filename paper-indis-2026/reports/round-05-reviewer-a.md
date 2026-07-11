# Round 05 — Reviewer A

Verified SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

## 51 numbered statuses

| # | Reproducibility check | Status | Finding |
|---:|---|---|---|
| 1 | Candidate hash | Accept | — |
| 2 | Eight-page visual pass | Accept | — |
| 3 | Title identifies domain | Accept | — |
| 4 | Author provenance | Accept | — |
| 5 | Abstract question coverage | Accept | — |
| 6 | Abstract reproducibility detail balance | Minor Revision | P1 |
| 7 | Abstract result scope | Accept | — |
| 8 | Introduction terminology | Accept | — |
| 9 | Predecessor citations | Accept | — |
| 10 | Same-node predicate | Accept | — |
| 11 | Binary network question | Accept | — |
| 12 | Binary storage question | Accept | — |
| 13 | Co-reference falsifier | Accept | — |
| 14 | Metric-boundary rule | Accept | — |
| 15 | Contribution boundaries | Accept | — |
| 16 | No new experiment disclosed | Accept | — |
| 17 | Source record sections cited | Accept | — |
| 18 | Corpus cardinality | Accept | — |
| 19 | Corpus filenames | Major Revision | P2 |
| 20 | Corpus digests printed/linked | Major Revision | P2 |
| 21 | Supplement persistent locator | Major Revision | P2 |
| 22 | Search labels printed | Accept | — |
| 23 | Search commands/tool/case rules | Major Revision | P3 |
| 24 | Visual-search procedure | Major Revision | P3 |
| 25 | Search alias recall | Major Revision | P4 |
| 26 | Context inspection | Accept | — |
| 27 | Producer/consumer tracing | Accept | — |
| 28 | Negative-entry double pass | Accept | — |
| 29 | Independent reviewer/adjudication | Minor Revision | P5 |
| 30 | Excluded evidence classes | Accept | — |
| 31 | Network predicate reproducible | Accept | — |
| 32 | Storage predicate reproducible | Accept | — |
| 33 | Reported/partial/absent classes | Accept | — |
| 34 | End-to-end audit replay | Major Revision | P2–P4 |
| 35 | Workload identity | Accept | — |
| 36 | Trial count | Accept | — |
| 37 | Correctness hash control | Accept | — |
| 38 | Cache-control disclosure | Accept | — |
| 39 | Physical topology | Accept | — |
| 40 | Runtime dependency version | Minor Revision | P6 |
| 41 | Capacity units | Minor Revision | P7 |
| 42 | Socket configuration | Accept | — |
| 43 | Figure 1 relation legend | Accept | — |
| 44 | Table I record categories | Accept | — |
| 45 | Table II source-selection replay | Minor Revision | P8 |
| 46 | Table III environment replay | Minor Revision | P6, P7 |
| 47 | Table IV evidence replay | Major Revision | P2 |
| 48 | Table V evidence replay | Major Revision | P2 |
| 49 | Discussion limitations | Accept | — |
| 50 | Conclusion traceability | Accept | — |
| 51 | Visual scan burden | Minor Revision | P9 |

## 12-element matrix

| Element | Status | Finding |
|---|---|---|
| Title | Accept | — |
| Abstract | Minor Revision | P1 |
| Core claim | Major Revision | P2–P4 |
| Contributions | Accept | — |
| Hypotheses/questions | Accept | — |
| Method/evidence design | Major Revision | P2–P5 |
| Controls/statistical judgment | Minor Revision | P6, P7 |
| Results | Major Revision | P2 |
| Related work | Minor Revision | P8 |
| Conclusion | Accept | — |
| Format | Accept | — |
| Readability | Minor Revision | P1, P9 |

## Non-Accept findings

- **P1 — Reproducibility detail overwhelms the abstract.** Locator: PDF p.1 Abstract. **Premise:** the abstract should summarize the evidence protocol rather than enumerate most of its schema. **Failure chain:** the long lists of required relation fields, hashes, topology gaps, and related mechanisms make the research question harder to recover, yet still do not provide the manifest needed to replay the audit.
- **P2 — The evidence package has no recoverable identifier in the PDF.** Locator: PDF p.1 Abstract; p.2 supplement paragraph; p.4 §IV.A source-corpus paragraphs; p.8 references. **Premise:** every input to a reproducibility-critical audit must be uniquely retrievable. **Counterexample:** an investigator can assemble any 18 plausible interface files and claim conformance because the PDF gives neither filenames, hashes, artifact URL, nor supplement reference; differing assemblies may contain or omit the co-referenced relation.
- **P3 — The search cannot be executed from the method description.** Locator: PDF p.4 §IV.A, opening right-column paragraph. **Premise:** a reproducible source search must state tool or manual procedure, case/substring rules, treatment of hyphenation, and how text inside visuals was examined. **Failure chain:** searching extracted text, source text, OCR, and manual renderings produces different match sets; the PDF says all text and visuals were searched but does not specify which process generated its negatives.
- **P4 — Search recall is not tested against aliases.** Locator: PDF p.4 §IV.A, same paragraph and the following two-pass description. **Premise:** negative retrieval requires evidence that synonymous fields are recognized. **Counterexample:** `ifHCOutOctets`, `txq`, `acting`, `up_set`, or `extent_to_osd` can encode the target relation without any enumerated word; both passes may share this blind spot.
- **P5 — Repeated passes do not establish reviewer reliability.** Locator: PDF p.4 §IV.A paragraph beginning “Two passes”; p.1 author block and p.8 references [4]–[5]. **Premise:** a self-audit with contextual judgments should report an independent reclassification or adjudication. **Failure chain:** the same person can reproduce the same mistaken interpretation through two evidence channels; no independent assessor or disagreement statistic is reported.
- **P6 — Wasmtime is unversioned.** Locator: PDF p.6 Table III Execution software row. **Premise:** an environment inventory should version the runtime that executes the evaluated module. **Failure chain:** two Wasmtime releases can differ in component behavior while matching every printed OS, Rust, and io_uring value; the row explicitly says the runtime version is not stated.
- **P7 — Capacity units do not reproduce the cluster total.** Locator: PDF p.6 Table III Storage row. **Premise:** hardware arithmetic must identify decimal versus binary capacity. **Reproduction:** 24 × 5.8 TB = 139.2 TB, not 154 TB; a result near 154 TB requires treating 5.8 as TiB, contrary to the printed unit.
- **P8 — Related-evidence selection cannot be replayed.** Locator: PDF p.3 §III opening; p.5 Table II. **Premise:** a novelty-boundary table needs a reproducible candidate-selection method. **Failure chain:** no database, date, query, or rejected-candidate record is given, so another investigator cannot reproduce why these systems are “closest.”
- **P9 — Dense evidence tables impede manual checking.** Locator: PDF p.5 Table II; p.6 Table III; p.7 Tables IV–V. **Premise:** the rendered submission should permit row-by-row verification without extreme zoom. **Reproduction:** long capitalized captions and small wrapped cells make it difficult to track a system or record across all columns at full-page view.
