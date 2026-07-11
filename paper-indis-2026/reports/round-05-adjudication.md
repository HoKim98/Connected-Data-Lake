# Round 05 — Independent Frozen-PDF Adjudication

## Frozen-file verification

- Recomputed SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`
- Recorded frozen SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`
- Result: exact match.
- All eight PDF pages were freshly rendered and inspected in order.
- No manuscript/PDF modification or rebuild was performed, and Git/`.git` was not accessed.

## Finding adjudication

Every non-Accept finding from both round-05 reviews is mapped below. Duplicate findings are grouped, with every label stated explicitly.

| Finding(s) | Decision | Surviving severity and basis |
|---|---|---|
| A-P1, A-P9, B-R5-K — abstract/table/provenance density | **Valid** | **Minor Revision.** The PDF renders correctly and remains legible, but the long abstract, compressed tables, and distributed boundary qualifications slow manual source-to-claim tracing. This is a presentation issue, not an evidence failure. |
| A-P2, B-R5-F — evidence package and provenance resolution | **Partly Valid** | **Minor Revision.** A stable PDF locator would protect the 18-file supplement’s discoverability if it becomes detached. The Major premise is overstated: pp.1–4 declare the titled accompanying supplement and specify its inventory, hashes, fields, and locators; the quantitative result is also attributed to Connected Figure 11 and the final cited publication. Thus only supplement/corpus discoverability survives, not the claim that the displayed B1/B3 numerical provenance is wholly unresolvable. |
| A-P3, A-P4, A-P5, B-R5-H — executable search, recall, and independent checking | **Partly Valid** | **Minor Revision.** Tool/case/token/OCR details, seeded recall, and an independent coding sample would improve replayability. The PDF nevertheless states the fixed corpus, full-text and visual search, named vocabulary, contextual reading, producer/consumer tracing, two passes, field-level predicates, and an exact-locator falsifier. Hypothetical aliases or raster identifiers do not demonstrate an actual missed record. |
| A-P6, A-P7, B-R5-E — runtime and capacity reconstruction | **A-P6 Invalid; A-P7 Valid; B-R5-E Partly Valid** | **Minor Revision.** The capacity issue survives: `4 × 6 × 5.8 TB = 139.2 TB`, not the displayed 154-TB cluster, and the caption distinguishes TB from TiB. The runtime demand is invalid: Table III explicitly reports that the predecessor did not state the Wasmtime version, this paper reproduces rather than reruns the environment, and no new runtime-dependent claim is made. |
| A-P8, B-R5-J — comparator selection and “closest” | **Partly Valid** | **Minor Revision.** Section III provides a record-based inclusion boundary, so the selection is not unexplained. A search date, candidate universe, or short exclusion log would make “closest” reproducible; the paper does not claim an exhaustive systematic review or quantitative ranking. |
| B-R5-A — rhetoric and precision exceed the performed decomposition | **Partly Valid** | **Minor Revision.** The title could signal documentary separation more explicitly. The precision premise is invalid: the PDF repeatedly calls 99.978% the predecessor’s reported result, and `1 − 6.64/(29.61 × 1024) ≈ 99.9781%`, so the displayed percentage is arithmetically compatible with the shown operands. |
| B-R5-B — statistical evidence is not displayed or recomputable | **Invalid** | The PDF identifies the confidence-interval protocol as inherited predecessor context and explicitly says that no unreported interval or variance is added. It does not use an interval, dispersion estimate, or trial vector to establish either documentary gap and makes no new inferential claim. Requiring new statistical reconstruction changes the declared study. |
| B-R5-C — trial independence/cache control is not operationally established | **Invalid** | These are proposed controls for rerunning or revalidating the predecessor experiment. The PDF expressly reproduces rather than reruns the result, attributes the trial/cache statements to Connected, and does not infer Ceph cache state, routed path, or supplier set from them. The premise is inapplicable to the documentary questions being adjudicated. |
| B-R5-D — sampled-resource reduction rules are missing | **Invalid** | CPU/memory aggregation is not used to support either network-boundary or storage-supplier finding. The paper lists inherited predecessor measures and the 200-ms sampling fact but performs no resource reanalysis or new experiment. Requiring collectors and aggregation formulas would answer predecessor benchmark-reproduction questions outside the declared study. |
| B-R5-I — methodological value lacks an outcome measure | **Partly Valid** | **Minor Revision.** The paper could explain the reuse value and consequence of its completeness predicates more directly. A held-out user study, audit-control experiment, or implemented instrumentation design is not required to establish the bounded publication-record decomposition and would constitute a different study. |

## Post-adjudication 51-item status matrix

Where the two reviews use different wording at the same numbered index, the status below is the worst surviving finding mapped by either reviewer to that index. Statistical-reconstruction, predecessor-trial, resource-aggregation, and runtime-version premises adjudicated Invalid do not propagate non-Accept status.

| # | Status | # | Status | # | Status |
|---:|---|---:|---|---:|---|
| 1 | Minor Revision | 18 | Accept | 35 | Accept |
| 2 | Minor Revision | 19 | Minor Revision | 36 | Accept |
| 3 | Accept | 20 | Minor Revision | 37 | Accept |
| 4 | Accept | 21 | Minor Revision | 38 | Accept |
| 5 | Accept | 22 | Accept | 39 | Accept |
| 6 | Minor Revision | 23 | Minor Revision | 40 | Accept |
| 7 | Accept | 24 | Minor Revision | 41 | Minor Revision |
| 8 | Minor Revision | 25 | Minor Revision | 42 | Accept |
| 9 | Minor Revision | 26 | Accept | 43 | Accept |
| 10 | Accept | 27 | Accept | 44 | Accept |
| 11 | Accept | 28 | Accept | 45 | Minor Revision |
| 12 | Accept | 29 | Minor Revision | 46 | Minor Revision |
| 13 | Minor Revision | 30 | Accept | 47 | Minor Revision |
| 14 | Minor Revision | 31 | Accept | 48 | Minor Revision |
| 15 | Minor Revision | 32 | Accept | 49 | Accept |
| 16 | Minor Revision | 33 | Accept | 50 | Minor Revision |
| 17 | Minor Revision | 34 | Minor Revision | 51 | Minor Revision |

No post-adjudication item is Major Revision or Reject.

## Post-adjudication 12-element status matrix

| Required element | Status | Basis |
|---|---|---|
| Title | Minor Revision | B-R5-A documentary-form clarification |
| Abstract | Minor Revision | A-P1/B-R5-K density; numerical-statistics premise is invalid |
| Core claim | Minor Revision | Artifact/search documentation concerns only |
| Contributions | Minor Revision | B-R5-I surviving utility framing |
| Hypotheses/questions | Accept | Two binary questions and an exact co-referenced falsifier |
| Method/evidence design | Minor Revision | Supplement discoverability, search replay/recall, and coding validation |
| Controls/statistical judgment | Minor Revision | Capacity reconciliation only; B-R5-B–R5-D and runtime-version premises are invalid |
| Results | Minor Revision | Corpus discoverability affects independent checking; statistical-reconstruction demand is invalid |
| Related work | Minor Revision | A-P8/B-R5-J selection documentation |
| Conclusion | Accept | Correctly preserves the unknown measurement boundary and corpus scope |
| Format | Minor Revision | B-R5-K distributed verification path |
| Readability | Minor Revision | A-P1/A-P9/B-R5-K |

## Round disposition

No **Valid** or **Partly Valid** finding survives at **Major Revision** or **Reject** severity. The worst surviving status is **Minor Revision**. Round 05 therefore counts.
