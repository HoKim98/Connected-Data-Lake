# Round 04 — Independent Frozen-PDF Adjudication

## Frozen-file verification

- Recomputed SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`
- Recorded frozen SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`
- Result: exact match.
- All eight PDF pages were freshly rendered and inspected in order.
- No manuscript/PDF modification or rebuild was performed, and Git/`.git` was not accessed.

## Finding adjudication

Every non-Accept finding from both round-04 reviews is mapped below. Duplicate findings are grouped, with every label stated explicitly.

| Finding(s) | Decision | Surviving severity and basis |
|---|---|---|
| A-S1, A-S9, B-R4-I — abstract/table density | **Valid** | **Minor Revision.** The PDF renders correctly and remains legible, but the long abstract, capitalized captions, and compressed multi-line cells slow separation of rules, inherited facts, and findings. This is a presentation issue, not an evidence failure. |
| A-S2 — “continues” lacks a roadmap classification test | **Invalid** | The paper maps its findings to the three directions *named by Connectable*; it does not claim an exhaustive or exclusive taxonomy. It also says these are roadmap terms rather than conformance rules. A separate observability label can coexist with, and does not contradict, the stated roadmap connection. |
| A-S3, B-R4-C — Table I/Table V semantic types | **A-S3 Valid; B-R4-C Partly Valid** | **Minor Revision.** Table I’s caption says “endpoints,” although its rows summarize records and a cross-paper comparison; its final direction cell also states evidence requirements rather than a roadmap name. Table V would be clearer if the absent required record were labeled explicitly as such. R4-C’s Major premise is overstated: these are explanatory synthesis tables, not a mechanically instantiated database schema, and the absence wording is explicit rather than an invented observed record. |
| A-S4, B-R4-G — comparator selection and “closest” | **Partly Valid** | **Minor Revision.** Section III supplies a record-based inclusion boundary, so the comparator set is not unexplained. A search date, candidate universe, or short exclusion log would make the “closest” wording reproducible; the paper does not claim an exhaustive systematic review. |
| A-S5, B-R4-B — evidence package/corpus has no durable PDF locator | **Partly Valid** | **Minor Revision.** A stable PDF locator would protect discoverability if the paper and supplement become detached. The Major premise is overstated: pp.1–4 explicitly declare an accompanying titled supplement and specify its 18-file inventory, per-file SHA-256 digests, fields, and exact locators. The PDF-only record does not establish that the declared package is absent. |
| A-S6, A-S7, B-R4-D — search recall, executable detail, and observer control | **Partly Valid** | **Minor Revision.** Query/case/token details, seeded recall, and an independent coding sample would strengthen replayability. The PDF nevertheless states the fixed corpus, full-text and visual search, named vocabulary, contextual reading, producer/consumer identity tracing, two passes, completeness predicates, and an exact-locator falsifier. Hypothetical aliases or raster labels do not demonstrate an actual missed record. |
| A-S8, B-R4-F — capacity, uncertainty, and runtime context | **A-S8 Valid; B-R4-F Partly Valid** | **Minor Revision.** The capacity issue survives: `4 × 6 × 5.8 TB = 139.2 TB`, not the displayed 154-TB cluster, and the caption distinguishes TB from TiB. The confidence-interval and runtime demands are invalid: the PDF explicitly says the predecessor did not report the interval values or Wasmtime version, reproduces rather than reruns that environment, and makes no new inferential or runtime-dependent claim. |
| B-R4-A — Figure 1 makes missing joins look like topology | **Invalid** | Figure 1 already distinguishes solid source relations from dashed cross-paper relations. Both dashed edges carry inline labels such as “not reported” or “volume not separated,” and the caption expressly says the reconstruction does not assert an integrated invocation. The proposed caption-hiding test does not remove those inline qualifications. |
| B-R4-E — incremental utility is not experimentally demonstrated | **Partly Valid** | **Minor Revision.** The contribution could explain the reuse value and consequence of its completeness tests more directly. Requiring a blinded audit experiment, implemented schema, or performance outcome is inapplicable to the declared bounded publication-record analysis and would constitute a different study. |
| B-R4-H — co-reference lacks an identity-safe join definition | **Partly Valid** | **Minor Revision.** Stating admissible stable identifiers and explicitly accepting any lossless join would reduce ambiguity. The Major premise is overstated because the PDF already says locations need not be equal, follows producer/consumer identities through registration and invocation, requires all relation fields, and makes an exact co-referenced locator the falsifier. |

## Post-adjudication 51-item status matrix

Where the two reviews use different wording at the same numbered index, the status below is the worst surviving finding mapped by either reviewer to that index. For B-R4-F, only the capacity-related milestones remain non-Accept; its interval and runtime premises are invalid.

| # | Status | # | Status | # | Status |
|---:|---|---:|---|---:|---|
| 1 | Accept | 18 | Accept | 35 | Accept |
| 2 | Accept | 19 | Accept | 36 | Accept |
| 3 | Minor Revision | 20 | Minor Revision | 37 | Minor Revision |
| 4 | Accept | 21 | Minor Revision | 38 | Accept |
| 5 | Accept | 22 | Minor Revision | 39 | Accept |
| 6 | Accept | 23 | Accept | 40 | Minor Revision |
| 7 | Minor Revision | 24 | Minor Revision | 41 | Minor Revision |
| 8 | Minor Revision | 25 | Minor Revision | 42 | Accept |
| 9 | Minor Revision | 26 | Minor Revision | 43 | Accept |
| 10 | Minor Revision | 27 | Minor Revision | 44 | Accept |
| 11 | Accept | 28 | Minor Revision | 45 | Minor Revision |
| 12 | Accept | 29 | Accept | 46 | Minor Revision |
| 13 | Minor Revision | 30 | Minor Revision | 47 | Accept |
| 14 | Accept | 31 | Accept | 48 | Accept |
| 15 | Minor Revision | 32 | Minor Revision | 49 | Accept |
| 16 | Minor Revision | 33 | Accept | 50 | Minor Revision |
| 17 | Minor Revision | 34 | Accept | 51 | Minor Revision |

No post-adjudication item is Major Revision or Reject.

## Post-adjudication 12-element status matrix

| Required element | Status | Basis |
|---|---|---|
| Title | Accept | Accurately scopes the subject and conclusion |
| Abstract | Minor Revision | A-S1/B-R4-I density and B-R4-B discoverability concern |
| Core claim | Minor Revision | Evidence/search documentation and B-R4-H join clarification |
| Contributions | Minor Revision | B-R4-E surviving utility framing; A-S2 is invalid |
| Hypotheses/questions | Accept | Two explicit binary questions and a co-referenced falsifier |
| Method/evidence design | Minor Revision | Supplement discoverability, search replay/recall, coding, and join detail |
| Controls/statistical judgment | Minor Revision | Search/coding controls and capacity reconciliation; interval/runtime premises are invalid |
| Results | Minor Revision | Artifact discoverability and table-label semantics, not result overclaiming |
| Related work | Minor Revision | A-S4/B-R4-G selection documentation |
| Conclusion | Accept | Correctly bounds the findings to the declared corpus |
| Format | Minor Revision | B-R4-I compression; B-R4-A is invalid |
| Readability | Minor Revision | A-S1/A-S9/B-R4-I |

## Round disposition

No **Valid** or **Partly Valid** finding survives at **Major Revision** or **Reject** severity. The worst surviving status is **Minor Revision**. Round 04 therefore counts.
