# Reviewer B — Hostile Review Round 01

Verified SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

All eight PDF pages were freshly rendered and inspected top-to-bottom. Page numbers below are 1-based PDF page indices. Status values are limited to **Accept**, **Minor Revision**, **Major Revision**, and **Reject**.

## 51 numbered statuses

| # | Milestone | Status | Finding |
|---:|---|---|---|
| 1 | File identity | Accept | — |
| 2 | Eight-page rendering integrity | Accept | — |
| 3 | Title fidelity | Accept | — |
| 4 | Authorship/affiliation | Accept | — |
| 5 | Abstract problem statement | Accept | — |
| 6 | Abstract concision | Minor Revision | R1-H |
| 7 | Abstract method summary | Accept | — |
| 8 | Abstract claim calibration | Accept | — |
| 9 | Index terms | Accept | — |
| 10 | Motivation | Accept | — |
| 11 | Definitions and acronyms | Accept | — |
| 12 | Research questions | Accept | — |
| 13 | Co-referenced falsifier | Accept | — |
| 14 | Metric-boundary rule | Accept | — |
| 15 | Storage-relation predicate | Accept | — |
| 16 | Network-relation predicate | Accept | — |
| 17 | Contribution enumeration | Accept | — |
| 18 | Contribution novelty | Major Revision | R1-E |
| 19 | Contribution significance | Major Revision | R1-E |
| 20 | Scope calibration | Accept | — |
| 21 | Research-lineage exposition | Accept | — |
| 22 | Publication-version identification | Accept | — |
| 23 | Item-level corpus enumeration | Major Revision | R1-A |
| 24 | Supplement resolvability | Major Revision | R1-A |
| 25 | Search-query reproducibility | Major Revision | R1-B |
| 26 | Search completeness | Major Revision | R1-C |
| 27 | Visual-search procedure | Minor Revision | R1-B |
| 28 | Identity-tracing reproducibility | Major Revision | R1-B |
| 29 | Coding reliability | Major Revision | R1-D |
| 30 | Negative-inference validity | Major Revision | R1-A–R1-D |
| 31 | Related-work inclusion rule | Minor Revision | R1-F |
| 32 | Related-work breadth | Accept | — |
| 33 | Related-work organization | Accept | — |
| 34 | “Closest” comparator claim | Minor Revision | R1-F |
| 35 | Publication-fact locators | Accept | — |
| 36 | Interface-fact locators | Major Revision | R1-A |
| 37 | Figure 1 legibility | Accept | — |
| 38 | Figure 1 epistemic distinction | Accept | — |
| 39 | Table I clarity | Accept | — |
| 40 | Table II traceability | Minor Revision | R1-F |
| 41 | Table III configuration clarity | Accept | — |
| 42 | Table IV network-record clarity | Accept | — |
| 43 | Table V storage-record evidence | Major Revision | R1-A |
| 44 | Reduction arithmetic | Accept | — |
| 45 | Confidence-interval reporting | Minor Revision | R1-G |
| 46 | Statistical-claim restraint | Accept | — |
| 47 | Alternative-explanation calibration | Accept | — |
| 48 | Threats to documentary validity | Major Revision | R1-C, R1-D |
| 49 | Conclusion calibration | Accept | — |
| 50 | Visible format | Accept | — |
| 51 | Readability | Minor Revision | R1-H |

## Non-Accept findings

- **R1-A — Evidence package is not reconstructible from this PDF.** Locator: p.1 Abstract; p.2 §I, final paragraph; p.4 §IV-A, second paragraph; p.7 Table V, “Storage-supplier record.” **Premise:** a paper whose main results are negative corpus findings must make the audited corpus and extraction evidence uniquely identifiable. **Failure chain:** the paper states that 18 files, their digests, fields, and exact locators are in a named supplement, but the PDF prints no itemized filenames, digest list, supplement identifier, citation, or retrieval locator; therefore a reader possessing only the paper cannot recreate the set whose absence supports Table V.

- **R1-B — Search and tracing cannot be replayed exactly.** Locator: p.4 §IV-A, first three paragraphs. **Premise:** a reproducible documentary method specifies executable queries and identity-join rules. **Failure chain:** the PDF names terms and two passes but omits search tool/version, case and token handling, Boolean combinations, treatment of hyphenation/figures, and the keys used to join producer and consumer identities; two reviewers can follow the prose and obtain different candidate records.

- **R1-C — Recall of the negative search is not tested.** Locator: p.4 §IV-A, first paragraph, list ending “link, and path.” **Premise:** an absence conclusion requires either schema-complete traversal or demonstrated query recall. **Counterexample:** a record using `acting_set`, `primary_osd`, `rx_bytes`, `src`, and `dst` can encode the supplying set and transfer quantity without any listed noun; the method reports no seeded-positive or synonym sensitivity test that would show this record is found.

- **R1-D — Context coding lacks independence controls.** Locator: p.4 §IV-A, “each match is read in context” and “Two passes”; p.4 §IV-B, interpretation of Figure 8 as logical flow; p.1 author line and p.8 refs. [4]–[5]. **Premise:** subjective classification of negative evidence, especially by authors reviewing their own predecessor work, needs a codebook and independent adjudication or agreement evidence. **Failure chain:** one coder may treat an endpoint arrow as associating bytes with the path while another treats it only as logical flow; the paper supplies no independent coding result capable of resolving that divergence.

- **R1-E — The incremental research contribution remains under-demonstrated.** Locator: p.2 §I, “It adds no controller, runtime, storage function, or benchmark” and contribution bullets; p.5 §IV-C and §V-B; p.6 §VI-B–C. **Premise:** a full systems paper should contribute a validated artifact, method, measurement, or generalizable inference beyond identifying omissions in two records. **Failure chain:** the paper explicitly adds no system or benchmark and does not measure either missing relation; mapping the two absences onto already named roadmap directions does not demonstrate that supplying them changes design or performance conclusions.

- **R1-F — Comparator selection is not reproducible.** Locator: p.3 §III opening paragraph; p.5 Table II and its “Closest related evidence” caption. **Premise:** “closest” and novelty-boundary assertions require a defined candidate pool and selection procedure. **Counterexample:** an unlisted system exposing invocation-to-replica provenance could dominate a listed aggregate-performance comparator; no search date, candidate inventory, or exclusion log lets a reviewer test that possibility.

- **R1-G — Invoked uncertainty is not shown.** Locator: p.5 §IV-D and §V-A; p.6 Table III, “Workload and controls”; p.7 Table IV. **Premise:** when 95% confidence intervals and 100 trials are invoked as support, the paper should identify the statistic and bounds. **Failure chain:** only point volumes are reproduced, so the reader cannot determine whether transfer volume varied across trials or whether the intervals apply solely to time and resource measures.

- **R1-H — Information density impedes scanning.** Locator: p.1 Abstract; p.5 Table II caption; p.6 Table III caption; p.7 Table IV caption. **Premise:** an eight-page synthesis should prioritize rapid comprehension. **Failure chain:** the 292-word abstract combines lineage, two experiments, two predicates, evidence provenance, two negative results, related-work positioning, and the contribution; long all-capital table captions compound the load even though the text remains legible.

## 12-element matrix

| Element | Status | Finding |
|---|---|---|
| Title | Accept | — |
| Abstract | Minor Revision | R1-H |
| Core claim | Major Revision | R1-A–R1-D |
| Contributions | Major Revision | R1-E |
| Hypotheses/questions | Accept | — |
| Method/evidence design | Major Revision | R1-A–R1-D |
| Controls/statistical judgment | Major Revision | R1-D, R1-G |
| Results | Major Revision | R1-A |
| Related work | Minor Revision | R1-F |
| Conclusion | Accept | — |
| Format | Accept | — |
| Readability | Minor Revision | R1-H |
