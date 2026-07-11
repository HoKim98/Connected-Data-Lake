# Round 01 — Independent Frozen-PDF Adjudication

## Frozen-file verification

- Recomputed SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`
- Recorded frozen SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`
- Result: exact match.
- All eight PDF pages were freshly rendered and inspected in order.
- No manuscript/PDF modification or rebuild was performed, and Git/`.git` was not accessed.

## Finding adjudication

Every non-Accept finding from both round-01 reviews is mapped below. Duplicate findings are grouped, but each label is explicit.

| Finding(s) | Decision | Surviving severity and basis |
|---|---|---|
| A-F1 — title does not name documentary study type | **Partly Valid** | **Minor Revision.** The title alone could identify the record-comparison design more directly. It does not, however, claim a new implementation, and the abstract and p.2 scope statement explicitly say that no controller, runtime, storage function, or benchmark is added. |
| A-F2, A-F9, B-R1-H — abstract/table density | **Valid** | **Minor Revision.** The 291/292-word abstract and long all-capital table captions are legible, but dense; Tables III–IV require close cross-column reading. This is a presentation issue, not an evidentiary defect. |
| A-F3 — roadmap mapping lacks an exclusion rule | **Invalid** | The paper maps its findings to the three directions *named by Connectable*; it does not claim an exhaustive taxonomy of all possible directions. It also explicitly says the roadmap terms are not conformance rules. Relabeling the gaps as observability or provenance does not contradict the stated mapping. |
| A-F4, B-R1-A — evidence package/corpus is not uniquely retrievable from the PDF | **Partly Valid** | **Minor Revision.** A stable locator in the PDF would protect discoverability if the paper and supplement become detached. The Major premise is overstated: pp.1–4 explicitly declare an accompanying, titled supplement and specify its 18-file inventory, SHA-256 digests, fields, and exact locators. Keeping those details in a supplement is applicable to the declared evidence design; the PDF-only record does not prove that the declared package is absent or non-reconstructible. |
| A-F5, B-R1-B, B-R1-C — search execution and recall | **Partly Valid** | **Minor Revision.** Tool/version, case/token rules, and a synonym or seeded-recall note would improve replayability. The PDF nevertheless states the fixed corpus, searched labels and nouns, full-text and visual inspection, contextual reading, public-interface identity tracing, two passes, exact completeness predicates, and a locator-based falsifier. Hypothetical aliases such as `rx_bytes` or `acting_set` do not demonstrate an actual missed record. |
| A-F6, B-R1-D — independent coding/reliability | **Partly Valid** | **Minor Revision.** Independent adjudication or a validation sample would strengthen a self-audit. The surviving issue is limited because the PDF defines field-level predicates, distinguishes partial from complete relations, uses two checks, and makes any exact co-referenced locator a falsifier; it does not infer implementation absence. |
| A-F7 — storage-capacity arithmetic | **Valid** | **Minor Revision.** Four nodes times six 5.8-TB drives gives 139.2 TB, whereas Table III also prints a 154-TB cluster. A TB/TiB, nominal/usable, or verbatim-source clarification is needed even though the table says it reproduces the published configuration. |
| A-F8, B-R1-F — comparator selection/“closest” evidence | **Partly Valid** | **Minor Revision.** Section III gives a record-based inclusion boundary, so the comparator set is not unexplained. A search date, candidate pool, or brief exclusion log would make the word “closest” more reproducible; the PDF does not claim an exhaustive systematic review. |
| B-R1-E — incremental contribution under-demonstrated | **Partly Valid** | **Minor Revision.** The contribution could be framed more explicitly as a documentary synthesis and reusable completeness test. The demand for a new system, runtime, counter, or benchmark is inapplicable to the declared publication-record study: new telemetry would answer whether the relation exists operationally, not whether the cited public records report it. The exact co-referenced-record falsifier also prevents the negative result from being true merely by definition. |
| B-R1-G — confidence-interval bounds are not shown | **Invalid** | The PDF says that the 95% confidence-interval protocol belongs to the predecessor experiment and explicitly declines to add unreported intervals or variance. It makes no new inferential or interval claim and does not use an omitted interval to establish either documentary gap. |

## Post-adjudication 51-item status matrix

Where the two reviews use different wording at the same numbered index, the status below is the worst surviving finding mapped by either reviewer to that index.

| # | Status | # | Status | # | Status |
|---:|---|---:|---|---:|---|
| 1 | Accept | 18 | Minor Revision | 35 | Accept |
| 2 | Accept | 19 | Minor Revision | 36 | Minor Revision |
| 3 | Accept | 20 | Accept | 37 | Accept |
| 4 | Minor Revision | 21 | Minor Revision | 38 | Minor Revision |
| 5 | Accept | 22 | Minor Revision | 39 | Accept |
| 6 | Minor Revision | 23 | Minor Revision | 40 | Minor Revision |
| 7 | Minor Revision | 24 | Minor Revision | 41 | Accept |
| 8 | Accept | 25 | Minor Revision | 42 | Accept |
| 9 | Accept | 26 | Minor Revision | 43 | Minor Revision |
| 10 | Accept | 27 | Minor Revision | 44 | Minor Revision |
| 11 | Accept | 28 | Minor Revision | 45 | Accept |
| 12 | Accept | 29 | Minor Revision | 46 | Accept |
| 13 | Accept | 30 | Minor Revision | 47 | Accept |
| 14 | Accept | 31 | Minor Revision | 48 | Minor Revision |
| 15 | Accept | 32 | Minor Revision | 49 | Accept |
| 16 | Accept | 33 | Accept | 50 | Accept |
| 17 | Accept | 34 | Minor Revision | 51 | Minor Revision |

No post-adjudication item is Major Revision or Reject.

## Post-adjudication 12-element status matrix

| Required element | Status | Basis |
|---|---|---|
| Title | Minor Revision | A-F1 surviving clarification |
| Abstract | Minor Revision | A-F2/B-R1-H density |
| Core claim | Minor Revision | A-F4–A-F6 and B-R1-A–R1-D surviving documentation concerns |
| Contributions | Minor Revision | B-R1-E surviving framing concern |
| Hypotheses/questions | Accept | Binary questions and exact falsifier are explicit |
| Method/evidence design | Minor Revision | Package discoverability, search replay detail, and coding validation |
| Controls/statistical judgment | Minor Revision | Independent-coding control only; B-R1-G is invalid |
| Results | Minor Revision | Supplement discoverability affects independent checking, not result calibration |
| Related work | Minor Revision | A-F8/B-R1-F comparator-selection documentation |
| Conclusion | Accept | Correctly limits findings to the declared corpus and not implementation |
| Format | Accept | No rendering defect; density is handled under readability |
| Readability | Minor Revision | A-F2/A-F9/B-R1-H |

## Round disposition

No **Valid** or **Partly Valid** finding survives at **Major Revision** or **Reject** severity. The worst surviving status is **Minor Revision**. Round 01 therefore counts.
