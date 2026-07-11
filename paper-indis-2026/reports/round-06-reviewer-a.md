# Round 06 — Reviewer A

Verified SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

All eight PDF pages were freshly rendered and inspected top-to-bottom in this round.

## 51 numbered statuses

| # | Novelty/positioning milestone | Status | Finding |
|---:|---|---|---|
| 1 | Frozen-file hash | Accept | — |
| 2 | Eight rendered pages | Accept | — |
| 3 | Title communicates subject | Accept | — |
| 4 | Title communicates record-analysis form | Minor Revision | N1 |
| 5 | Author identity | Accept | — |
| 6 | Abstract identifies two predecessors | Accept | — |
| 7 | Abstract identifies new question | Accept | — |
| 8 | Abstract concision | Minor Revision | N2 |
| 9 | Introduction separates prior studies | Accept | — |
| 10 | Motivation for physical-path distinction | Accept | — |
| 11 | Central hypothesis attribution | Accept | — |
| 12 | Network question | Accept | — |
| 13 | Placement question | Accept | — |
| 14 | Exact falsifier | Accept | — |
| 15 | Measurement-boundary rule | Accept | — |
| 16 | First contribution distinct | Accept | — |
| 17 | Second contribution distinct | Accept | — |
| 18 | Third contribution classification | Minor Revision | N3 |
| 19 | Explicit non-mechanism claim | Accept | — |
| 20 | Novelty bounded against storage functions | Accept | — |
| 21 | Novelty bounded against pushdown | Accept | — |
| 22 | Novelty bounded against network/storage systems | Accept | — |
| 23 | Audit-method lineage | Minor Revision | N4 |
| 24 | Related-work candidate selection | Minor Revision | N5 |
| 25 | Comparator summaries traceable | Accept | — |
| 26 | Source corpus declared | Accept | — |
| 27 | Evidence package locatable | Major Revision | N6 |
| 28 | Per-file identities recoverable | Major Revision | N6 |
| 29 | Search terms visible | Accept | — |
| 30 | Search recall demonstrated | Major Revision | N7 |
| 31 | Two-pass method | Accept | — |
| 32 | Independent interpretation | Minor Revision | N8 |
| 33 | Network predicate | Accept | — |
| 34 | Storage predicate | Accept | — |
| 35 | Absence scope | Accept | — |
| 36 | B1/B3 result retained rather than reclaimed | Accept | — |
| 37 | Topology inconsistency identified | Accept | — |
| 38 | Storage-supplier gap identified | Accept | — |
| 39 | Negative findings reproducible | Major Revision | N6, N7 |
| 40 | Alternative classification considered | Minor Revision | N3 |
| 41 | Figure 1 adds synthesis | Accept | — |
| 42 | Table I adds synthesis | Accept | — |
| 43 | Table II supports novelty boundary | Minor Revision | N4, N5 |
| 44 | Table III supports topology | Accept | — |
| 45 | Table IV supports network question | Accept | — |
| 46 | Table V supports storage question | Accept | — |
| 47 | Discussion explains independence | Accept | — |
| 48 | Discussion avoids first-system claim | Accept | — |
| 49 | Conclusion is bounded | Accept | — |
| 50 | Reference breadth | Accept | — |
| 51 | Presentation density | Minor Revision | N2, N9 |

## 12-element matrix

| Element | Status | Finding |
|---|---|---|
| Title | Minor Revision | N1 |
| Abstract | Minor Revision | N2 |
| Core claim | Major Revision | N6, N7 |
| Contributions | Minor Revision | N3 |
| Hypotheses/questions | Accept | — |
| Method/evidence design | Major Revision | N6–N8 |
| Controls/statistical judgment | Accept | — |
| Results | Major Revision | N6 |
| Related work | Minor Revision | N4, N5 |
| Conclusion | Accept | — |
| Format | Accept | — |
| Readability | Minor Revision | N2, N9 |

## Non-Accept findings

- **N1 — The title does not reveal that novelty is documentary.** Locator: PDF p.1 title; p.2 §I paragraphs defining the paper’s difference and contribution. **Premise:** a paper whose novelty is a cross-publication evidence decomposition should signal that form. **Failure chain:** “Separating … in a Programmable Data Lake” can reasonably promise a new mechanism, although the body explicitly adds no mechanism, runtime, or benchmark.
- **N2 — The abstract dilutes the novelty statement.** Locator: PDF p.1 Abstract. **Premise:** the abstract should distinguish inherited results from the new result with minimal surrounding detail. **Failure chain:** extensive predecessor descriptions, tuple definitions, artifact details, and related-work conclusions surround the new negative findings, making it difficult to see which claims originate in this paper.
- **N3 — Roadmap continuation is not distinguished from a new concern.** Locator: PDF p.2 §I contribution bullet 3; p.3 Table I; p.7 §VII. **Premise:** an interpretive novelty claim needs criteria for category membership. **Counterexample:** per-path measurement could be an observability direction that supports but is not identical to Accelerated Data Transfer; the text gives no rule for choosing continuation over a fourth direction.
- **N4 — The paper positions technical mechanisms but not its audit method.** Locator: PDF p.3 §III and p.5 Table II. **Premise:** related work should position the methodology that constitutes the paper’s principal novelty. **Failure chain:** cited discussion explains storage functions, placement, and path observation, but does not compare this negative source-record audit with systematic mapping, software archaeology, provenance audit, or evidence-synthesis methods; methodological novelty and rigor remain uncontextualized.
- **N5 — The “closest” technical systems are not selected reproducibly.** Locator: PDF p.3 §III opening; p.5 Table II caption/body. **Premise:** comparator selection used to exclude novelty should disclose a candidate universe and selection rule. **Counterexample:** adding an omitted system with joined placement and transfer records could change the table’s boundary, but no date, database, query, or rejected candidate set is reported.
- **N6 — The source-evidence supplement is named but not uniquely identified.** Locator: PDF p.1 Abstract; p.2 final §I paragraph; p.4 §IV.A corpus paragraphs; p.8 references. **Premise:** the novel negative findings require an immutable, recoverable evidence package. **Failure chain:** the PDF prints only a title and 18-file count, without file names, hashes, artifact URL, or reference; different packages can fit that description and support different novelty claims.
- **N7 — The negative search has no recall evidence.** Locator: PDF p.4 §IV.A opening paragraphs. **Premise:** novelty based on “not reported” requires assurance that equivalent terms were discoverable. **Counterexample:** a source can report `egress_octets`, `acting_set`, or an extent-to-OSD map without matching the printed vocabulary; no synonym map or seeded counterexample test is shown.
- **N8 — Self-audit judgment is not independently checked.** Locator: PDF p.4 §IV.A “Two passes” paragraph; p.1 authors and references [4]–[5] on p.8. **Premise:** interpretation of the authors’ prior interfaces should include independent adjudication or reported agreement. **Failure chain:** two evidence channels can share one mistaken semantic judgment; the PDF identifies no separate reviewer or disagreement process.
- **N9 — Novelty evidence is visually compressed.** Locator: PDF p.5 Table II; p.7 Tables IV–V. **Premise:** the tables carrying novelty boundaries should be easy to compare at ordinary page scale. **Reproduction:** small wrapped cells and long captions slow comparison of execution placement, network observation, data-placement record, and retained boundary.
