# Round 03 — Independent Frozen-PDF Adjudication

## Frozen-file verification

- Recomputed SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`
- Recorded frozen SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`
- Result: exact match.
- All eight PDF pages were freshly rendered and inspected in order.
- No manuscript/PDF modification or rebuild was performed, and Git/`.git` was not accessed.

## Finding adjudication

Every non-Accept finding from both round-03 reviews is mapped below. Duplicate findings are grouped, with every label stated explicitly.

| Finding(s) | Decision | Surviving severity and basis |
|---|---|---|
| A-Q1, A-Q9, B-R3-H — abstract/table density | **Valid** | **Minor Revision.** The PDF renders correctly and remains legible, but the long bold abstract, capitalized captions, and compressed multi-line cells slow separation of inherited facts, analysis rules, and new findings. This is a readability issue, not an evidentiary defect. |
| A-Q2, B-R3-A — source snapshot/evidence package identification | **Partly Valid** | **Minor Revision.** A stable PDF locator would protect discoverability if the paper and supplement become detached. The Major premise is overstated: pp.1–4 explicitly declare an accompanying titled supplement and specify its 18-file inventory, per-file SHA-256 digests, fields, and exact locators. The PDF-only record does not establish that the declared package is absent. |
| A-Q3, B-R3-B — search specification and recall | **Partly Valid** | **Minor Revision.** Tool/case/token details and synonym or seeded-recall testing would improve replayability. The PDF nevertheless states the fixed corpus, full-text and visual search, named vocabulary, contextual reading, producer/consumer tracing, two passes, field-level completeness predicates, and an exact-locator falsifier. Hypothetical aliases do not demonstrate an actual missed record. |
| A-Q4 — significant figures and confidence intervals | **Invalid** | The 99.978% value is explicitly retained as the predecessor’s reported result and is arithmetically consistent with the displayed operands: `1 − 6.64/(29.61 × 1024) ≈ 99.9781%`. The PDF also states that no unreported interval or variance is added and makes no new interval claim for transfer volume. |
| A-Q5, B-R3-F — capacity and quantitative context | **A-Q5 Valid; B-R3-F Partly Valid** | **Minor Revision.** The capacity portion survives: `4 × 6 × 5.8 TB = 139.2 TB`, not the printed 154-TB cluster, and the caption distinguishes TB from TiB. A verbatim-source, nominal/usable, or TB/TiB explanation is needed. B-R3-F’s confidence-interval portion is invalid for the same reason as A-Q4: the paper identifies the protocol as inherited and does not invent unavailable bounds. |
| A-Q6 — unversioned Wasmtime runtime | **Invalid** | Table III expressly reports that the predecessor did not state the runtime version. This paper reproduces rather than reruns that environment and makes no component-support or benchmark-reproducibility claim dependent on a newly inferred version. The requested version is unavailable source information, not a defect in the declared documentary result. |
| A-Q7 — numerical sensitivity using hypothetical storage traffic | **Invalid** | The proposed 29.61-GiB storage–gateway value is fabricated, not reported evidence. Assigning it to both conditions would directly violate the paper’s metric-boundary rule and its explicit refusal to assign percentages to unreported quantities. Such a scenario does not test the declared corpus finding. |
| A-Q8, B-R3-G — comparator selection and “closest” | **Partly Valid** | **Minor Revision.** Section III provides a record-based inclusion boundary, so the comparator set is not unexplained. A search date, candidate universe, or short exclusion log would make “closest” reproducible; the paper does not claim an exhaustive systematic review. |
| B-R3-C — co-referenced record and join semantics | **Partly Valid** | **Minor Revision.** Explicitly saying that any lossless join passes would remove residual ambiguity. The Major premise is contradicted by the PDF’s operative rule: locations “need not be equal,” completeness is field-based, and any exact co-referenced locator containing the required dataset/binding, invocation, execution-host, and supplier-set elements falsifies the gap. |
| B-R3-D — effect of the decomposition is not established | **Partly Valid** | **Minor Revision.** The paper could state the consequence and reuse value of the two completeness tests more directly. Requiring a new architecture, measurement, or corrected performance outcome is inapplicable to the declared publication-record decomposition; new telemetry would answer a different operational question. |
| B-R3-E — Table I mixes directions and evidence requirements | **Valid** | **Minor Revision.** The “Remaining Connected direction” column names roadmap/future-system directions in its first two rows but lists evidence requirements in the cross-paper row. The row is understandable, yet the column heading or final-cell wording should use one semantic type. |

## Post-adjudication 51-item status matrix

Where the two reviews use different wording at the same numbered index, the status below is the worst surviving finding mapped by either reviewer to that index.

| # | Status | # | Status | # | Status |
|---:|---|---:|---|---:|---|
| 1 | Accept | 18 | Minor Revision | 35 | Accept |
| 2 | Accept | 19 | Minor Revision | 36 | Accept |
| 3 | Accept | 20 | Accept | 37 | Minor Revision |
| 4 | Accept | 21 | Minor Revision | 38 | Accept |
| 5 | Accept | 22 | Minor Revision | 39 | Minor Revision |
| 6 | Minor Revision | 23 | Minor Revision | 40 | Minor Revision |
| 7 | Minor Revision | 24 | Minor Revision | 41 | Accept |
| 8 | Accept | 25 | Minor Revision | 42 | Accept |
| 9 | Accept | 26 | Minor Revision | 43 | Minor Revision |
| 10 | Accept | 27 | Minor Revision | 44 | Accept |
| 11 | Accept | 28 | Minor Revision | 45 | Accept |
| 12 | Accept | 29 | Minor Revision | 46 | Minor Revision |
| 13 | Minor Revision | 30 | Minor Revision | 47 | Accept |
| 14 | Accept | 31 | Minor Revision | 48 | Minor Revision |
| 15 | Minor Revision | 32 | Accept | 49 | Accept |
| 16 | Accept | 33 | Accept | 50 | Accept |
| 17 | Accept | 34 | Minor Revision | 51 | Minor Revision |

No post-adjudication item is Major Revision or Reject.

## Post-adjudication 12-element status matrix

| Required element | Status | Basis |
|---|---|---|
| Title | Accept | Accurately names the two separated variables |
| Abstract | Minor Revision | A-Q1/B-R3-H density |
| Core claim | Minor Revision | Artifact/search documentation, join clarity, and consequence framing |
| Contributions | Minor Revision | B-R3-D surviving consequence framing |
| Hypotheses/questions | Minor Revision | B-R3-C lossless-join clarification |
| Method/evidence design | Minor Revision | Supplement discoverability, search replay/recall, and join semantics |
| Controls/statistical judgment | Minor Revision | Capacity reconciliation only; A-Q4/A-Q6 and the interval portion of B-R3-F are invalid |
| Results | Minor Revision | Evidence discoverability and B-R3-D consequence framing, not result overclaiming |
| Related work | Minor Revision | A-Q8/B-R3-G comparator-selection documentation |
| Conclusion | Accept | Correctly bounds the result to the declared record and avoids invented measurements |
| Format | Accept | No rendering defect; density is handled under readability |
| Readability | Minor Revision | A-Q1/A-Q9/B-R3-H |

## Round disposition

No **Valid** or **Partly Valid** finding survives at **Major Revision** or **Reject** severity. The worst surviving status is **Minor Revision**. Round 03 therefore counts.
