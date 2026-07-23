# Pre-freeze Reviewer A — Raw PDF-only Review

The reviewer was given only `main.pdf`; no source, guideline, report, or manuscript hint was supplied.

## Guideline milestones 1–51

The PDF contains no definitions or mapping for the numbered milestones. Accordingly, the reviewer marked G01–G51 `Major Revision` because the numbered premises were unavailable under the PDF-only restriction. The reviewer supplied this common chain: pages 1–8 do not define “guideline milestone” or map numbers 1–51 to premises; the reported/not-reported rule in page 4, Section IV-A is unrelated; assigning a substantive status to an unidentified premise would fabricate the premise.

## Element status matrix

| Element | Status |
|---|---|
| Title | Major Revision |
| Abstract | Major Revision |
| Core claim | Reject |
| Contributions | Reject |
| Hypotheses/questions | Major Revision |
| Method/evidence design | Reject |
| Controls/statistical judgment | Major Revision |
| Results | Reject |
| Related work | Major Revision |
| Conclusion | Major Revision |
| Format | Accept |
| Readability | Major Revision |

### Title — Major Revision

- Locator: p. 1, title.
- Premise: a title should identify the actual study type and not imply that the named system properties were newly measured or implemented.
- Failure chain: the title promises network-transfer-volume and storage-placement research “in” a programmable data lake, while p. 2, Section I says the paper adds no controller, runtime, storage function, or benchmark. Sections V–VI measure neither storage-facing traffic nor physical placement; they examine predecessor records.
- Counterexample: storage-side traffic could vary without changing any reported finding. A title identifying separation or record analysis would fit the evidence more closely.

### Abstract — Major Revision

- Locator: p. 1, Abstract.
- Premise: an abstract should be concise, self-contained, and distinguish inherited results from new evidence.
- Failure chain: the inherited 99.978% result is prominent, while the new negative claims depend on “complete publications and supplied master source tree.” No immutable revision, search protocol, or source-evidence locator appears in the PDF.
- Counterexample: two different master revisions could disagree about whether a node identity is retained.

### Core claim — Reject

- Locator: p. 2, Section I contribution bullets; p. 4, Sections IV-A–C; p. 6, Sections VI-B–C; pp. 7–8, Sections VII–VIII.
- Premise: the central claim must follow from reproducible evidence and use a model capable of representing the claimed relation.
- Failure chain 1: the core result is absence-of-reporting, but Section IV-A places exact source locators in an accompanying report.
- Failure chain 2: the PDF defines `in-storage-node` as same-node execution without another network hop but shows a DGX-2 gateway/server node and four other RBD storage nodes; it retains both descriptions without choosing the analysis rule.
- Failure chain 3: a striped replicated RBD read may involve several objects, object storage daemons, devices, and nodes rather than one supplying node.
- Counterexample: one invocation served by nodes A, B, and C has no singular invocation-to-node relation.

### Contributions — Reject

- Locator: p. 2, Section I contribution bullets; p. 4, Section IV-A; pp. 7–8, Sections VII–VIII.
- Premise: a contribution should add a validated mechanism, measurement, method, dataset, formal result, or reproducible synthesis.
- Failure chain: the bullets retain an existing result, observe missing records, and relate the omissions to predecessor roadmap labels; no new code or experiment is added.
- Counterexample: Tables IV and V can be produced from the predecessor summaries even without source inspection.

### Hypotheses/questions — Major Revision

- Locator: pp. 1–2, Section I; p. 6, Section VI-C.
- Premise: questions need observable variables and falsification criteria.
- Failure chain: the explicit hypothesis belongs to Connected; “how far” lacks a partial-evidence rule; roadmap labels are not conformance requirements.
- Counterexample: direct execution could be visible only through telemetry outside the selected boundaries while receiving the same classification.

### Method/evidence design — Reject

- Locator: p. 2, Section I; p. 4, Sections IV-A–C.
- Premise: a negative audit requires an immutable corpus, reproducible search/coding rules, and inspectable evidence.
- Failure chain: the PDF gives no commit/archive hash, inventory, search expressions, alias rules, independent coding, or artifact citation; exact source locators exist only in a supplement.
- Counterexample: an unlisted telemetry interface could carry a serving-object identity without changing the selected boundaries.

### Controls/statistical judgment — Major Revision

- Locator: p. 5, Section IV-D and Section V-A; p. 6, Table III.
- Premise: quantitative claims need a defined measurement boundary, independence, uncertainty, and material confounder controls.
- Failure chain: 100 trials are called independent without an order/autocorrelation record; only the server page cache is dropped; 95% intervals are stated but not reproduced; result hashing controls correctness rather than traffic attribution.
- Counterexample: warmed backend state can correlate trials, and application payload bytes can differ from wire bytes.

### Results — Reject

- Locator: p. 5, Sections V-A–B; p. 6, Sections VI-A–C; p. 7, Tables IV–V and Section VII.
- Premise: results must observe the study variables and support the inference.
- Failure chain: the numeric result is inherited; no per-interface counter, trace, object storage daemon identity, extent map, or common invocation record is presented.
- Counterexample: full backend reads, cached reads, and concurrent replica-recovery traffic all satisfy the tables while implying different storage-facing volumes.

### Related work — Major Revision

- Locator: pp. 3–5, Sections III-A–C and Table II.
- Premise: selection and comparison dimensions for “closest evidence” should be reproducible and commensurate.
- Failure chain: the PDF gives no formal inclusion/exclusion rule and compresses heterogeneous systems into qualitative categories.
- Counterexample: aggregate host–target traffic can be coded as either named-path evidence or insufficient per-segment evidence.

### Conclusion — Major Revision

- Locator: pp. 7–8, Section VIII.
- Premise: the conclusion must remain within demonstrated scope.
- Failure chain: missing public fields become two “records needed” without stating that non-reporting is not non-implementation or that a read can involve a set of holders.
- Counterexample: an implementation could retain internal placement telemetry while omitting it from the inspected public boundary.

### Readability — Major Revision

- Locator: p. 1, Abstract; pp. 3–7, Figure 1 and Tables I–V; pp. 5–8, Sections V–VIII.
- Premise: evidence boundaries and inherited versus new findings should be understandable without reconstruction.
- Failure chain: dense captions and repeated negative findings do not formalize “record,” “endpoint,” “relation,” or the Group B metric boundary.
- Counterexample: a reader still cannot determine whether 29.61 GiB is payload, interface-counter, or topology-wide traffic—the ambiguity the paper itself identifies.
