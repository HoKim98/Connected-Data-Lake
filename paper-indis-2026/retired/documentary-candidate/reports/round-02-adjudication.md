# Round 02 — Independent Frozen-PDF Adjudication

## Frozen-file verification

- Recomputed SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`
- Recorded frozen SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`
- Result: exact match.
- All eight PDF pages were freshly rendered and inspected in order.
- No manuscript/PDF modification or rebuild was performed, and Git/`.git` was not accessed.

## Finding adjudication

Every non-Accept finding from both round-02 reviews is mapped below. Duplicate findings are grouped, with every label stated explicitly.

| Finding(s) | Decision | Surviving severity and basis |
|---|---|---|
| A-R2-F1 — title omits the evidentiary form | **Partly Valid** | **Minor Revision.** The title could identify the documentary comparison more directly. It does not claim a deployed mechanism, however, and the abstract plus p.2 explicitly state that the work adds no controller, runtime, storage function, or benchmark. |
| A-R2-F2, A-R2-F9, B-R2-I — abstract/table density | **Valid** | **Minor Revision.** The abstract and evidence tables remain legible, but their long field lists, capitalized captions, and compressed multi-line cells slow scanning and row-wise verification. This is a presentation issue, not an evidentiary failure. |
| A-R2-F3 — roadmap continuation lacks an alternative-category exclusion rule | **Invalid** | The paper maps its findings to the three directions *named by Connectable*; it does not offer an exhaustive taxonomy of every possible concern. It also states that these are roadmap terms rather than conformance rules. Calling the same missing measurement “observability” does not contradict its connection to Accelerated Data Transfer. |
| A-R2-F4, B-R2-C — evidence package/corpus has no stable PDF locator | **Partly Valid** | **Minor Revision.** A stable locator in the PDF would protect discoverability if the paper and supplement become detached. The Major premise is overstated: pp.1–4 explicitly declare an accompanying titled supplement and describe its 18-file inventory, per-file SHA-256 digests, fields, and exact locators. Externalizing those details to an accompanying supplement is compatible with the declared evidence design; the PDF-only record does not establish that the package is absent. |
| A-R2-F5, A-R2-F6, B-R2-D — search recall, replay detail, and independent checking | **Partly Valid** | **Minor Revision.** Tool/case/token rules, synonym or seeded-recall testing, and an independent adjudication sample would improve replayability. The PDF nevertheless states the fixed corpus, searched text and visuals, named vocabulary, contextual reading, producer/consumer identity tracing, two passes, field-level completeness predicates, and an exact-locator falsifier. Hypothetical aliases do not demonstrate an actual missed record, and the result is limited to what the declared public corpus reports. |
| A-R2-F7, B-R2-E — Table III capacity basis | **Valid** | **Minor Revision.** Four nodes times six 5.8-TB drives gives 139.2 TB, while the row also reports a 154-TB cluster. Because the caption distinguishes TB from TiB, a verbatim-source, nominal/usable, or TB/TiB explanation is needed. |
| A-R2-F8, B-R2-G — comparator selection and “closest” | **Partly Valid** | **Minor Revision.** Section III supplies a record-based inclusion boundary, so the set is not unexplained. A search date, candidate universe, or concise exclusion log would make the superlative “closest” reproducible; the paper does not claim an exhaustive systematic review. |
| B-R2-A — storage-gap result is entailed by the setup | **Partly Valid** | **Minor Revision.** The paper could explain the consequence and nontriviality of the documentary gap more directly. The result is not logically entailed merely by the studies being independent: the explicit exact co-referenced-record falsifier allows a shared public identity or relation to reverse it. The paper also consistently claims only a bounded record decomposition, not failure of an integrated operational instance. |
| B-R2-B — storage predicate excludes equivalent evidence | **Partly Valid** | **Minor Revision.** A sentence explicitly accepting any lossless join would remove residual ambiguity. The claimed exclusion is otherwise contradicted by the PDF’s representation: locations “need not be equal,” the predicate is field-based, and any exact co-referenced locator containing dataset state/binding, invocation, execution host, and supplier set falsifies the gap. A separate immutable catalog can therefore participate if it supplies the declared co-reference. |
| B-R2-F — inherited confidence intervals are not tied to transfer volume | **Invalid** | The PDF identifies the confidence-interval protocol as an inherited predecessor control and explicitly says that no unreported interval or variance is added. It makes no interval claim for transfer volume and uses no omitted interval to support either documentary absence result. Demanding new bounds would contradict the paper’s stated statistical restraint. |

## Post-adjudication 51-item status matrix

Where the two reviews use different wording at the same numbered index, the status below is the worst surviving finding mapped by either reviewer to that index.

| # | Status | # | Status | # | Status |
|---:|---|---:|---|---:|---|
| 1 | Accept | 18 | Minor Revision | 35 | Accept |
| 2 | Accept | 19 | Minor Revision | 36 | Accept |
| 3 | Accept | 20 | Accept | 37 | Accept |
| 4 | Minor Revision | 21 | Minor Revision | 38 | Minor Revision |
| 5 | Accept | 22 | Minor Revision | 39 | Minor Revision |
| 6 | Minor Revision | 23 | Minor Revision | 40 | Minor Revision |
| 7 | Minor Revision | 24 | Minor Revision | 41 | Accept |
| 8 | Accept | 25 | Minor Revision | 42 | Accept |
| 9 | Accept | 26 | Minor Revision | 43 | Minor Revision |
| 10 | Accept | 27 | Minor Revision | 44 | Accept |
| 11 | Accept | 28 | Minor Revision | 45 | Accept |
| 12 | Accept | 29 | Minor Revision | 46 | Minor Revision |
| 13 | Accept | 30 | Minor Revision | 47 | Accept |
| 14 | Accept | 31 | Minor Revision | 48 | Minor Revision |
| 15 | Minor Revision | 32 | Accept | 49 | Minor Revision |
| 16 | Accept | 33 | Minor Revision | 50 | Accept |
| 17 | Accept | 34 | Minor Revision | 51 | Minor Revision |

No post-adjudication item is Major Revision or Reject.

## Post-adjudication 12-element status matrix

| Required element | Status | Basis |
|---|---|---|
| Title | Minor Revision | A-R2-F1 surviving clarification |
| Abstract | Minor Revision | A-R2-F2/B-R2-I density |
| Core claim | Minor Revision | B-R2-A/B-R2-B and evidence-protocol documentation concerns |
| Contributions | Minor Revision | B-R2-A surviving significance framing; A-R2-F3 is invalid |
| Hypotheses/questions | Minor Revision | B-R2-B representation-independence clarification |
| Method/evidence design | Minor Revision | Supplement discoverability, search replay/recall, and independent validation |
| Controls/statistical judgment | Minor Revision | B-R2-D independent-validation concern; B-R2-F is invalid |
| Results | Minor Revision | Evidence discoverability and B-R2-A consequence framing, not result overclaiming |
| Related work | Minor Revision | A-R2-F8/B-R2-G comparator-selection documentation |
| Conclusion | Minor Revision | B-R2-A/B-R2-C surviving support/discoverability concerns; its stated scope remains calibrated |
| Format | Accept | No rendering defect; density is handled under readability |
| Readability | Minor Revision | A-R2-F2/A-R2-F9/B-R2-I |

## Round disposition

No **Valid** or **Partly Valid** finding survives at **Major Revision** or **Reject** severity. The worst surviving status is **Minor Revision**. Round 02 therefore counts.
