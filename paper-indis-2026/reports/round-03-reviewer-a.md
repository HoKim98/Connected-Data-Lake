# Round 03 — Reviewer A

Verified SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

## 51 numbered statuses

| # | Quantitative/evidence milestone | Status | Finding |
|---:|---|---|---|
| 1 | SHA-256 match | Accept | — |
| 2 | All eight pages inspected | Accept | — |
| 3 | Title accurately names variables | Accept | — |
| 4 | Author metadata | Accept | — |
| 5 | Abstract states predecessor conditions | Accept | — |
| 6 | Abstract length and density | Minor Revision | Q1 |
| 7 | Abstract units defined | Accept | — |
| 8 | Abstract scope qualification | Accept | — |
| 9 | Motivation distinguishes traffic segments | Accept | — |
| 10 | Hypothesis source identified | Accept | — |
| 11 | Same-node test operationalized | Accept | — |
| 12 | Network question operationalized | Accept | — |
| 13 | Storage question operationalized | Accept | — |
| 14 | Co-reference required | Accept | — |
| 15 | Metric-boundary rule explicit | Accept | — |
| 16 | Contribution bounded | Accept | — |
| 17 | No integrated instance assumed | Accept | — |
| 18 | Predecessor measurements separated | Accept | — |
| 19 | Source publications cited | Accept | — |
| 20 | Source file count | Accept | — |
| 21 | Source file identities available in PDF | Major Revision | Q2 |
| 22 | Digest inventory available in PDF | Major Revision | Q2 |
| 23 | Exact-locator audit recoverable | Major Revision | Q2 |
| 24 | Search terms stated | Accept | — |
| 25 | Search recall calibrated | Major Revision | Q3 |
| 26 | Negative checks duplicated | Accept | — |
| 27 | Scope exclusions declared | Accept | — |
| 28 | Completeness predicates | Accept | — |
| 29 | Endpoint/quantity association | Accept | — |
| 30 | Eligible/supplying distinction | Accept | — |
| 31 | B1 input value | Accept | — |
| 32 | B3 result value | Accept | — |
| 33 | Binary-unit conversion | Accept | — |
| 34 | Reduction calculation | Accept | — |
| 35 | Significant-figure restraint | Minor Revision | Q4 |
| 36 | Trial count disclosed | Accept | — |
| 37 | Confidence-interval values | Minor Revision | Q4 |
| 38 | Cache/correctness controls | Accept | — |
| 39 | Storage topology | Accept | — |
| 40 | Capacity arithmetic | Minor Revision | Q5 |
| 41 | Runtime version | Minor Revision | Q6 |
| 42 | Unknown storage traffic not imputed | Accept | — |
| 43 | Consequence of unknown traffic quantified | Minor Revision | Q7 |
| 44 | Figure 1 distinguishes observed/dashed edges | Accept | — |
| 45 | Table I lineage summary | Accept | — |
| 46 | Table II candidate coverage | Minor Revision | Q8 |
| 47 | Table III configuration content | Accept | — |
| 48 | Table IV measurement boundary | Accept | — |
| 49 | Table V placement boundary | Accept | — |
| 50 | Conclusion preserves reported scope | Accept | — |
| 51 | Dense numeric tables legible | Minor Revision | Q9 |

## 12-element matrix

| Element | Status | Finding |
|---|---|---|
| Title | Accept | — |
| Abstract | Minor Revision | Q1 |
| Core claim | Major Revision | Q2, Q3 |
| Contributions | Accept | — |
| Hypotheses/questions | Accept | — |
| Method/evidence design | Major Revision | Q2, Q3 |
| Controls/statistical judgment | Minor Revision | Q4–Q6 |
| Results | Major Revision | Q2 |
| Related work | Minor Revision | Q8 |
| Conclusion | Accept | — |
| Format | Accept | — |
| Readability | Minor Revision | Q1, Q9 |

## Non-Accept findings

- **Q1 — Abstract is too dense for rapid quantitative comprehension.** Locator: PDF p.1 Abstract. **Premise:** a quantitative abstract should make the comparison, boundary, and conclusion visible without embedding most of the audit schema. **Failure chain:** the B1/B3 result is surrounded by long lists of storage relation fields, artifact details, three roadmap names, and several negative claims, making the measured value and the unmeasured path hard to separate on first reading.
- **Q2 — The fixed evidence base cannot be reconstructed from this PDF.** Locator: PDF p.1 Abstract; p.2 final §I paragraph; p.4 §IV.A source-corpus paragraphs. **Premise:** reproducibility of a corpus-wide absence requires the actual corpus manifest and immutable audit entries. **Counterexample:** two collections can each contain 18 public-interface files while only one includes an interface carrying a supplier-set field; because the PDF prints neither filenames nor hashes nor an artifact locator, both are observationally identical to its description.
- **Q3 — Recall of the negative search is not measured.** Locator: PDF p.4 §IV.A, paragraph listing search labels and nouns. **Premise:** absence testing must show that its query vocabulary recognizes semantically equivalent evidence. **Counterexample:** a counter named `ifHCOutOctets` or a Ceph field named `acting` can report the sought boundary/set without containing any printed search noun; the two passes do not constitute a seeded recall experiment.
- **Q4 — Precision and interval information are not aligned.** Locator: PDF p.1 Abstract; p.5 §IV.D and §V.A; p.6 Table III Workload and controls. **Premise:** a retained percentage should carry precision compatible with an “approximately 6.64 MiB” operand, and invoked confidence intervals should be visible when used to characterize 100 trials. **Failure chain:** 99.978% appears exact to three decimal percentage points while the B3 operand is approximate and no transfer-volume interval or dispersion is reproduced; plausible trial variation can exceed the displayed final digit.
- **Q5 — Storage capacity uses an unexplained decimal/binary conversion.** Locator: PDF p.6 Table III Storage row. **Premise:** capacity arithmetic must state whether device figures are TB or TiB. **Reproduction:** 24 drives at 5.8 TB total 139.2 TB; 154 TB is instead close to the decimal equivalent of 24 × 5.8 TiB. The row labels the drive figure TB and does not explain the conversion.
- **Q6 — A material execution dependency is unversioned.** Locator: PDF p.6 Table III Execution software row. **Premise:** a reproduced execution environment should version the runtime executing the WebAssembly operation. **Failure chain:** the row explicitly says Wasmtime’s version is not stated; two versions can differ in component support while all other printed versions remain identical.
- **Q7 — No numerical sensitivity illustrates why the missing path matters.** Locator: PDF p.5 §V.B final paragraphs; p.7 §VII right column. **Premise:** a measurement-boundary paper should demonstrate the range of system-level conclusions compatible with the same reported value. **Counterexample:** adding 29.61 GiB of storage–gateway traffic to both conditions changes a 99.978% client-facing reduction to about 49.99% over the two segments, whereas adding zero leaves it 99.978%; both conform to the declared unknown boundary.
- **Q8 — Related-system coverage is not auditable.** Locator: PDF p.3 §III opening and p.5 Table II. **Premise:** evidence labeled “closest” and used to bound novelty needs a stated candidate-search process. **Failure chain:** omission of one system with per-path bytes and object-to-OSD identity can change multiple Table II boundary conclusions, but no search date, query, or candidate universe is provided.
- **Q9 — Tables III and IV are overcompressed.** Locator: PDF p.6 Table III; p.7 Table IV. **Premise:** numeric provenance should be readable at normal page scale. **Reproduction:** socket options, hardware values, and evidence-boundary text are set in small, densely wrapped cells; following a single row across columns requires substantial zoom.
