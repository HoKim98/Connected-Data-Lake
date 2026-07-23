# Round 01 — Reviewer A

Verified SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

All eight PDF pages were freshly rendered and inspected top-to-bottom in this round.

## 51-status matrix

| # | Milestone | Status | Finding |
|---:|---|---|---|
| 1 | File integrity | Accept | — |
| 2 | Eight rendered pages complete | Accept | — |
| 3 | Title names topic | Accept | — |
| 4 | Title names study type | Minor Revision | F1 |
| 5 | Authorship information | Accept | — |
| 6 | Abstract states problem | Accept | — |
| 7 | Abstract concision | Minor Revision | F2 |
| 8 | Abstract reports quantity | Accept | — |
| 9 | Keywords | Accept | — |
| 10 | Motivation | Accept | — |
| 11 | Scope boundary | Accept | — |
| 12 | Central claim precision | Accept | — |
| 13 | Definitions | Accept | — |
| 14 | Questions explicit | Accept | — |
| 15 | Co-referenced falsifier | Accept | — |
| 16 | Metric-boundary rule | Accept | — |
| 17 | Contribution list | Accept | — |
| 18 | Contribution significance | Minor Revision | F3 |
| 19 | Lineage separation | Accept | — |
| 20 | Corpus size stated | Accept | — |
| 21 | Corpus retrieval | Major Revision | F4 |
| 22 | Supplement retrieval | Major Revision | F4 |
| 23 | Publication versions | Accept | — |
| 24 | Search vocabulary | Major Revision | F5 |
| 25 | Search context reading | Accept | — |
| 26 | Two-pass checking | Accept | — |
| 27 | Independent coding | Minor Revision | F6 |
| 28 | Inclusion boundary | Accept | — |
| 29 | Network completeness predicate | Accept | — |
| 30 | Storage completeness predicate | Accept | — |
| 31 | Reported/not-implemented distinction | Accept | — |
| 32 | Negative-result reproducibility | Major Revision | F4, F5 |
| 33 | B1/B3 condition identity | Accept | — |
| 34 | Unit consistency | Accept | — |
| 35 | Percentage arithmetic | Accept | — |
| 36 | Statistical restraint | Accept | — |
| 37 | Environment reconstruction | Accept | — |
| 38 | Hardware-capacity consistency | Minor Revision | F7 |
| 39 | Runtime disclosure | Accept | — |
| 40 | Network-path separation | Accept | — |
| 41 | Placement-set separation | Accept | — |
| 42 | Figure 1 semantics | Accept | — |
| 43 | Table I synthesis | Accept | — |
| 44 | Table II comparator basis | Minor Revision | F8 |
| 45 | Table III relevance | Accept | — |
| 46 | Table IV traceability | Accept | — |
| 47 | Table V traceability | Accept | — |
| 48 | Discussion restraint | Accept | — |
| 49 | Conclusion alignment | Accept | — |
| 50 | Format | Accept | — |
| 51 | Readability | Minor Revision | F2, F9 |

## 12-element matrix

| Element | Status | Finding |
|---|---|---|
| Title | Minor Revision | F1 |
| Abstract | Minor Revision | F2 |
| Core claim | Major Revision | F4, F5 |
| Contributions | Minor Revision | F3 |
| Hypotheses/questions | Accept | — |
| Method/evidence design | Major Revision | F4–F6 |
| Controls/statistical judgment | Accept | — |
| Results | Major Revision | F4 |
| Related work | Minor Revision | F8 |
| Conclusion | Accept | — |
| Format | Accept | — |
| Readability | Minor Revision | F2, F9 |

## Non-Accept findings

- **F1 — Documentary study type is absent from the title.** Locator: PDF p.1 title; p.2 §I, paragraphs before the questions. **Premise:** a title should distinguish an operational system evaluation from a record audit. **Failure chain:** the title can describe a new data-lake mechanism, yet §I says no controller, runtime, storage function, or benchmark is added; readers cannot identify the evidence type from the title.
- **F2 — The abstract is overpacked.** Locator: PDF p.1 Abstract. **Premise:** the abstract should expose problem, method, result, and limitation without reproducing method-detail lists. **Reproduction:** it occupies nearly the full left column and continues into the right, enumerating roadmap terms, five storage fields, metric qualifications, evidence packaging, and related-system boundaries before the introduction.
- **F3 — The roadmap mapping lacks an exclusion rule.** Locator: PDF p.2 §I contribution bullet 3; p.3 Table I; p.7 §VII. **Premise:** a categorical contribution must distinguish its categories from reasonable rivals. **Counterexample:** missing per-path counters can be called observability, and missing supplier identity can be called provenance; no rule shows why these cannot be separate directions rather than continuations of the three named roadmap items.
- **F4 — The decisive evidence package is not uniquely retrievable from the PDF.** Locator: PDF p.1 Abstract; p.2 final §I paragraph; p.4 §IV.A source-corpus paragraphs; p.8 References. **Premise:** an absence claim over a fixed source corpus must expose an immutable corpus locator and audit log. **Failure chain:** the PDF names 18 files and a supplement but prints no filenames, digest list, repository, URL, or supplement reference; two different 18-file sets can satisfy the description and yield opposite negative findings.
- **F5 — Negative-search recall is not established.** Locator: PDF p.4 §IV.A, first three paragraphs. **Premise:** lexical absence testing needs the complete query set, synonym treatment, or a recall test. **Counterexample:** evidence expressed as `tx_bytes`, `octets`, ingress/egress, CRUSH acting set, placement group, or OSD mapping can omit the printed terms “volume, counter, interface, link, path,” so both passes can miss it.
- **F6 — Interpretive coding has no independent check.** Locator: PDF p.4 §IV.A “Two passes” paragraph; p.1 authors; p.8 references [4]–[5]. **Premise:** a contextual self-audit should report independent coding, adjudication, or a validation sample. **Failure chain:** publication search and interface tracing can repeat the same interpretation error; no coder count, disagreement, or adjudication is reported.
- **F7 — The storage inventory is arithmetically ambiguous.** Locator: PDF p.6 Table III, Storage row. **Premise:** reproduced capacity labels must use coherent units. **Reproduction:** 4 nodes × 6 drives × 5.8 TB = 139.2 TB, not 154 TB; about 154 TB requires approximately 5.8 TiB/6.4 TB per drive, so either the per-drive unit or total needs clarification.
- **F8 — “Closest related evidence” is not reproducibly selected.** Locator: PDF p.3 §III opening; p.5 Table II. **Premise:** a comparator set used to bound novelty should state candidate source, date/query, and inclusion rule. **Counterexample:** an omitted system that records both placement and path bytes would alter Table II’s claimed boundary, but the PDF supplies no procedure for deciding whether it belongs.
- **F9 — Dense tables slow verification.** Locator: PDF p.5 Table II; p.6 Table III; p.7 Tables IV–V. **Premise:** evidence tables should remain readily comparable at normal page view. **Reproduction:** long all-capital captions and small, tightly packed multi-line cells require zooming and repeated cross-column tracking, especially in Tables III and IV.
