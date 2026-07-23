# Round 08 — Reviewer A

Verified SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

All eight PDF pages were freshly rendered and inspected top-to-bottom in this round.

## 51 numbered statuses

| # | Final hostile check | Status | Finding |
|---:|---|---|---|
| 1 | SHA-256 | Accept | — |
| 2 | All rendered pages inspected | Accept | — |
| 3 | Title topic | Accept | — |
| 4 | Title claim scope | Accept | — |
| 5 | Authors/affiliation | Accept | — |
| 6 | Abstract problem | Accept | — |
| 7 | Abstract main result | Accept | — |
| 8 | Abstract brevity | Minor Revision | H1 |
| 9 | Introduction motivation | Accept | — |
| 10 | Research lineage | Accept | — |
| 11 | Central hypothesis boundary | Accept | — |
| 12 | Network research question | Accept | — |
| 13 | Storage research question | Accept | — |
| 14 | Co-referenced falsifier | Accept | — |
| 15 | Metric-boundary association rule | Accept | — |
| 16 | Three contributions stated | Accept | — |
| 17 | Third contribution classification | Minor Revision | H2 |
| 18 | Non-integration caveat | Accept | — |
| 19 | Figure 1 reconstructive status | Accept | — |
| 20 | Table I body semantics | Accept | — |
| 21 | Table I caption semantics | Minor Revision | H3 |
| 22 | Related-work technical breadth | Accept | — |
| 23 | Related-work selection audit | Minor Revision | H4 |
| 24 | Final publication versions | Accept | — |
| 25 | Eighteen-file count | Accept | — |
| 26 | File manifest recoverability | Major Revision | H5 |
| 27 | Supplement recoverability | Major Revision | H5 |
| 28 | Printed search terms | Accept | — |
| 29 | Executable search protocol | Major Revision | H6 |
| 30 | Search recall | Major Revision | H6 |
| 31 | Two evidence passes | Accept | — |
| 32 | Independent adjudication | Minor Revision | H7 |
| 33 | Complete network tuple | Accept | — |
| 34 | Complete storage tuple | Accept | — |
| 35 | Metric/topology non-association | Accept | — |
| 36 | Reported/not-implemented distinction | Accept | — |
| 37 | B1/B3 input/query controls | Accept | — |
| 38 | 99.978% computation | Accept | — |
| 39 | Unknown path not estimated | Accept | — |
| 40 | Consequence of unknown path | Minor Revision | H8 |
| 41 | Hardware topology | Accept | — |
| 42 | Capacity units | Minor Revision | H9 |
| 43 | Figure 1 readability | Accept | — |
| 44 | Table II evidence categories | Accept | — |
| 45 | Table III configuration | Accept | — |
| 46 | Table IV boundary synthesis | Accept | — |
| 47 | Table V identity synthesis | Accept | — |
| 48 | Discussion restraint | Accept | — |
| 49 | Conclusion scope | Accept | — |
| 50 | Layout integrity | Accept | — |
| 51 | Evidence-table readability | Minor Revision | H10 |

## 12-element matrix

| Element | Status | Finding |
|---|---|---|
| Title | Accept | — |
| Abstract | Minor Revision | H1 |
| Core claim | Major Revision | H5, H6 |
| Contributions | Minor Revision | H2 |
| Hypotheses/questions | Accept | — |
| Method/evidence design | Major Revision | H5–H7 |
| Controls/statistical judgment | Minor Revision | H9 |
| Results | Major Revision | H5 |
| Related work | Minor Revision | H4 |
| Conclusion | Accept | — |
| Format | Accept | — |
| Readability | Minor Revision | H1, H10 |

## Non-Accept findings

- **H1 — Abstract remains substantially overfilled.** Locator: PDF p.1 Abstract. **Premise:** an abstract should permit immediate separation of inherited measurements, new analysis, and new conclusions. **Failure chain:** the block enumerates both predecessor architectures, three roadmap terms, B1/B3 values, topology, two completeness predicates, artifact mechanics, two negative findings, and related-work boundaries, leaving no concise visual hierarchy.
- **H2 — Roadmap continuation is argued thematically, not decided by a rule.** Locator: PDF p.2 §I contribution bullet 3; p.3 Table I; p.7 discussion. **Premise:** classification presented as a result should be reproducible. **Counterexample:** a path-counter gap can constitute an observability direction while still informing Accelerated Data Transfer; nothing in the stated predicate rules out that categorization.
- **H3 — Table I caption and body use different semantic units.** Locator: PDF p.3 Table I. **Premise:** caption terminology should match the row/column ontology. **Reproduction:** the caption calls the contents endpoints, but “Published record” cells contain readiness, duration, resources, transfer volume, and cross-paper visibility; these are not endpoints.
- **H4 — Related-work inclusion is not replayable.** Locator: PDF p.3 §III opening; p.5 Table II. **Premise:** a “closest evidence” set supporting novelty boundaries requires a disclosed candidate search and selection rule. **Failure chain:** no query, date, database/venue scope, or exclusion log is given; adding one omitted joined-path/placement system could change the retained-boundary claims.
- **H5 — The evidence package cannot be uniquely recovered from the PDF.** Locator: PDF p.1 Abstract; p.2 supplement paragraph; p.4 §IV.A source record; p.8 references. **Premise:** a corpus-wide negative result requires immutable access to the corpus and locator table. **Counterexample:** two different 18-file manifests can satisfy the prose, with only one containing a co-referenced supplier record; the PDF provides no filenames, hash list, URL, artifact ID, or supplement reference to distinguish them.
- **H6 — The negative search is neither executable nor recall-calibrated.** Locator: PDF p.4 §IV.A opening three paragraphs. **Premise:** reproducible absence testing must state search mechanics and demonstrate recognition of aliases. **Counterexample:** manual render review, source-text search, and extracted-text search handle diagrams and hyphenation differently, while identifiers such as `out_octets`, `acting_set`, and `extent_map` evade the printed noun list; no command/query log or seeded test resolves either problem.
- **H7 — The two passes lack independent adjudication.** Locator: PDF p.4 §IV.A paragraph beginning “Two passes”; p.1 authors and p.8 references [4]–[5]. **Premise:** contextual self-review should report an independent assessor or disagreement procedure. **Failure chain:** the same semantic assumption can generate matching negatives in both publication and interface passes, so agreement between passes does not estimate classification error.
- **H8 — The practical effect of the unknown path is left qualitative.** Locator: PDF p.5 §V.B; p.7 final discussion paragraph. **Premise:** a paper centered on a missing measurement boundary should show how that absence alters possible conclusions. **Counterexample:** if storage–gateway bytes equal 29.61 GiB in both cases, a two-segment comparison yields about 49.99% reduction; if they are zero it yields 99.978%. Both fit the reported values, but no numerical sensitivity appears.
- **H9 — Capacity arithmetic is unresolved.** Locator: PDF p.6 Table III Storage row. **Premise:** reported configuration totals must share a stated unit basis. **Reproduction:** 24 × 5.8 TB is 139.2 TB rather than 154 TB; treating each figure as 5.8 TiB nearly produces the stated decimal total, but the row labels it TB.
- **H10 — Central evidence tables are too dense at normal scale.** Locator: PDF p.5 Table II; p.6 Table III; p.7 Tables IV–V. **Premise:** a reviewer should be able to trace each row across evidence columns without excessive zoom. **Reproduction:** small type, long uppercase captions, and heavily wrapped cells substantially slow row-wise comparison.
