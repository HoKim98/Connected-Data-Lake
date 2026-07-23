# Round 02 — Reviewer A

Verified SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

All eight PDF pages were freshly rendered and inspected top-to-bottom in this round.

## 51 numbered statuses

| # | Check | Status | Finding |
|---:|---|---|---|
| 1 | Hash identity | Accept | — |
| 2 | Pages 1–8 render | Accept | — |
| 3 | Topic visible in title | Accept | — |
| 4 | Documentary nature visible in title | Minor Revision | R2-F1 |
| 5 | Author block | Accept | — |
| 6 | Abstract motivation | Accept | — |
| 7 | Abstract economy | Minor Revision | R2-F2 |
| 8 | Abstract states bounded result | Accept | — |
| 9 | Index terms | Accept | — |
| 10 | Introduction motivates two paths | Accept | — |
| 11 | Predecessor roles distinguished | Accept | — |
| 12 | Central hypothesis quoted | Accept | — |
| 13 | Same-node definition applied | Accept | — |
| 14 | Questions binary | Accept | — |
| 15 | Falsifier co-referenced | Accept | — |
| 16 | Metric-boundary predicate explicit | Accept | — |
| 17 | Contributions enumerated | Accept | — |
| 18 | New knowledge beyond predecessors | Minor Revision | R2-F3 |
| 19 | Negative result scoped | Accept | — |
| 20 | Supplement named | Accept | — |
| 21 | Supplement locatable from PDF | Major Revision | R2-F4 |
| 22 | Eighteen-file corpus reproducible | Major Revision | R2-F4 |
| 23 | Authoritative versions identified bibliographically | Accept | — |
| 24 | Search terms disclosed | Accept | — |
| 25 | Search synonym coverage | Major Revision | R2-F5 |
| 26 | Matches read in context | Accept | — |
| 27 | Producer/consumer tracing | Accept | — |
| 28 | Independent confirmation | Minor Revision | R2-F6 |
| 29 | Generated/private-state exclusion explicit | Accept | — |
| 30 | Complete network relation defined | Accept | — |
| 31 | Complete storage relation defined | Accept | — |
| 32 | Negative entries falsifiable | Accept | — |
| 33 | Corpus audit repeatable from PDF alone | Major Revision | R2-F4, R2-F5 |
| 34 | B1/B3 shared workload | Accept | — |
| 35 | B1/B3 correctness control | Accept | — |
| 36 | Reported percentage recomputes | Accept | — |
| 37 | Unknown path not fabricated | Accept | — |
| 38 | Confidence-interval restraint | Accept | — |
| 39 | Hardware topology sufficient | Accept | — |
| 40 | Capacity labels coherent | Minor Revision | R2-F7 |
| 41 | Client–gateway relation separated | Accept | — |
| 42 | Storage–gateway relation separated | Accept | — |
| 43 | Eligible copies distinguished from supplier set | Accept | — |
| 44 | Figure 1 distinguishes reconstructed links | Accept | — |
| 45 | Table I preserves lineage | Accept | — |
| 46 | Table II comparator selection | Minor Revision | R2-F8 |
| 47 | Table III provenance wording | Accept | — |
| 48 | Tables IV–V answer questions | Accept | — |
| 49 | Discussion avoids implementation absence | Accept | — |
| 50 | Conclusion remains within record scope | Accept | — |
| 51 | Page-level readability | Minor Revision | R2-F9 |

## 12-element matrix

| Element | Status | Finding |
|---|---|---|
| Title | Minor Revision | R2-F1 |
| Abstract | Minor Revision | R2-F2 |
| Core claim | Major Revision | R2-F4, R2-F5 |
| Contributions | Minor Revision | R2-F3 |
| Hypotheses/questions | Accept | — |
| Method/evidence design | Major Revision | R2-F4–R2-F6 |
| Controls/statistical judgment | Accept | — |
| Results | Major Revision | R2-F4 |
| Related work | Minor Revision | R2-F8 |
| Conclusion | Accept | — |
| Format | Accept | — |
| Readability | Minor Revision | R2-F2, R2-F9 |

## Non-Accept findings

- **R2-F1 — Title omits the comparison’s evidentiary form.** PDF p.1 title; p.2 §I, second through fourth left-column paragraphs. **Premise:** readers should be able to tell whether “separating” denotes a deployed mechanism or an analysis of records. **Failure chain:** the title admits both readings, but the body expressly adds no mechanism or benchmark and only decomposes predecessor evidence.
- **R2-F2 — Abstract carries method-section detail.** PDF p.1 Abstract. **Premise:** an abstract should foreground the question and result rather than enumerate every audit field. **Reproduction:** the block spans most of the first column and continues in the second while listing the complete-network tuple, complete-storage tuple, artifact hashing, multiple gaps, and related-system boundaries.
- **R2-F3 — The third contribution is not independently classified.** PDF p.2 §I contribution bullet 3; p.3 Table I; p.7 §VII right column. **Premise:** mapping a gap to pre-existing roadmap directions needs criteria that rule out alternative categories. **Counterexample:** an instrumentation gap can remain an observability problem even if its eventual measurement would inform Accelerated Data Transfer; the PDF does not state when “continuation” rather than a distinct concern is warranted.
- **R2-F4 — Evidence needed to reproduce the negative result is outside any PDF locator.** PDF p.2 final §I paragraph; p.4 §IV.A, first four right-column paragraphs; p.8 references. **Premise:** a fixed-corpus absence result must let a reader recover the exact corpus and audit entries. **Failure chain:** the PDF gives a supplement title and a count of 18 files, but no artifact address, filenames, hashes, or reference entry; substituting one file while retaining the count cannot be detected from the PDF and may reverse the result.
- **R2-F5 — The printed vocabulary cannot establish exhaustive recall.** PDF p.4 §IV.A, opening right-column paragraph. **Premise:** a negative lexical audit must demonstrate coverage of equivalent terminology. **Counterexample:** `bytes_sent`, `rx_octets`, `acting_set`, `pg_map`, or `primary_osd` can encode exactly the sought quantities or supplier relation without matching the enumerated nouns; no synonym expansion or seeded-recall test is reported.
- **R2-F6 — Two passes are methodological, not independent.** PDF p.4 §IV.A, paragraph beginning “Two passes”; p.1 author names and p.8 references [4]–[5]. **Premise:** contextual judgments about the authors’ own prior systems benefit from an independent assessor or reported adjudication. **Failure chain:** the same interpretation can govern both full-publication search and interface tracing, producing agreement without measuring error; the PDF reports no second coder or disagreement handling.
- **R2-F7 — Table III mixes an unexplained capacity basis.** PDF p.6 Table III, Storage row. **Premise:** a configuration table should distinguish decimal raw capacity from binary usable/device capacity. **Reproduction:** 24 × 5.8 TB gives 139.2 TB, whereas the row reports a 154-TB cluster; the latter is compatible with roughly 5.8 TiB per drive, but that unit conversion is not stated.
- **R2-F8 — Comparator coverage is asserted rather than reproduced.** PDF p.3 §III opening paragraph; p.5 Table II. **Premise:** “closest” comparators used to exclude novelty should come from a described candidate-selection process. **Counterexample:** a system omitted because it uses a different label could contain a joined path-and-placement record and change the claimed boundary; no search date, venue set, or candidate list is given.
- **R2-F9 — Evidence tables are visually compressed.** PDF p.5 Table II; p.6 Table III; p.7 Table IV. **Premise:** a reviewable evidence table must allow row-wise comparison without disproportionate zoom. **Reproduction:** small type, long capitalized captions, and multi-line cells make endpoint and boundary columns difficult to track at normal full-page view.
