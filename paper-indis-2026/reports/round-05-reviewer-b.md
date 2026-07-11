# Hostile Review Round 05 — Reviewer B

Verified PDF SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

All eight pages were freshly rendered and inspected in order for this round. This pass treats every quantitative and measurement statement as an auditable claim and uses only the frozen PDF.

## 51 milestone statuses

| # | Milestone | Status | Basis |
|---:|---|---|---|
| 1 | Title describes the actual operation performed | Minor Revision | R5-A |
| 2 | Title distinguishes measurement from documentary separation | Minor Revision | R5-A |
| 3 | Abstract bounds absence claims to the corpus | Accept | It says the inspected publications/interfaces do not report the relations. |
| 4 | Abstract’s numerical result is directly auditable | Major Revision | R5-B, R5-F |
| 5 | Measurement problem is clearly motivated | Accept | Page 1 distinguishes client traffic, storage traffic, and placement records. |
| 6 | Central negative finding is falsifiable | Accept | Page 2 supplies an exact-record falsifier. |
| 7 | Documentary scope is explicit | Accept | The paper says it adds no new benchmark or mechanism. |
| 8 | Incremental methodological novelty is established | Major Revision | R5-I |
| 9 | Practical significance is measured | Major Revision | R5-I |
| 10 | Network and storage evidence are conceptually separated | Accept | Distinct completeness predicates are stated. |
| 11 | Research questions are explicit | Accept | Two binary questions appear on page 2. |
| 12 | Questions map to reported findings | Accept | Sections V–VIII answer each separately. |
| 13 | Audited corpus can be reconstructed | Major Revision | R5-F |
| 14 | Search procedure is executable | Major Revision | R5-H |
| 15 | Visual-search recall is controlled | Major Revision | R5-H |
| 16 | Negative coding is independently checked | Major Revision | R5-H |
| 17 | Decisive source evidence is accessible from the PDF | Major Revision | R5-F |
| 18 | Authoritative predecessor versions are declared | Accept | Section IV-A names the final publication versions. |
| 19 | Excluded evidence classes are declared | Accept | Private state, generated artifacts, and internal telemetry are excluded. |
| 20 | Quantitative source locations are directly traceable | Major Revision | R5-B, R5-F |
| 21 | Number of trials is stated | Accept | Table III reports 100 trials per condition. |
| 22 | Trial independence is established | Major Revision | R5-C |
| 23 | Condition order/randomization is reported | Minor Revision | R5-C |
| 24 | Cache and carry-over state are controlled | Major Revision | R5-C |
| 25 | Correctness-hash control is reproducible | Minor Revision | R5-C |
| 26 | Confidence-interval estimator is specified | Major Revision | R5-B |
| 27 | Confidence-interval endpoints are shown | Major Revision | R5-B |
| 28 | Dispersion is reported | Major Revision | R5-B |
| 29 | Trial-level data are available | Major Revision | R5-B, R5-F |
| 30 | Resource sampling frequency is reported | Accept | Table III states 200 ms. |
| 31 | CPU samples have a stated aggregation rule | Major Revision | R5-D |
| 32 | Memory samples have a stated aggregation rule | Major Revision | R5-D |
| 33 | Duration and resource summaries can be recomputed | Major Revision | R5-B, R5-D |
| 34 | Storage-capacity configuration is arithmetically consistent | Major Revision | R5-E |
| 35 | Decimal/binary unit labels are defined | Accept | Table III distinguishes GB/GiB and TB/TiB. |
| 36 | Execution runtime is versioned | Minor Revision | R5-E |
| 37 | Network counter/interface/link boundary is identified | Accept | Its absence is the reported network result, not silently inferred. |
| 38 | Separate storage–server volume is reported | Accept | The paper correctly records that the declared corpus supplies none. |
| 39 | Group B volume is not reinterpreted as a physical-path total | Accept | Sections IV-B and V retain the predecessor’s label and state its boundary is unknown. |
| 40 | B1–B3 reduction arithmetic is correct | Accept | Converting 29.61 GiB to MiB yields approximately the stated 99.978% reduction to 6.64 MiB. |
| 41 | Numerical precision is supported by displayed inputs | Minor Revision | R5-A |
| 42 | Supplier-set absence is distinguished from replica count | Accept | Sections IV-A and VI make this distinction explicit. |
| 43 | Same-node placement criterion is explicit | Accept | Page 2 defines it as execution on the node holding the data without another hop. |
| 44 | Alternative hidden telemetry is acknowledged | Accept | Section VII allows relations outside the public corpus. |
| 45 | “Closest” quantitative comparators are reproducibly selected | Major Revision | R5-J |
| 46 | Comparator dimensions are visible | Accept | Table II shows placement, observation, record, and retained-boundary columns. |
| 47 | Limitations prevent implementation-level inference | Accept | “Not reported” is explicitly not “not implemented.” |
| 48 | Conclusion preserves measurement uncertainty | Accept | Page 8 claims no unreported quantity and does not manufacture one. |
| 49 | References are enumerated | Accept | Twenty-four numbered references are present. |
| 50 | Quantitative verification path is readable | Minor Revision | R5-K |
| 51 | Measurement evidence has a durable, verified artifact path | Major Revision | R5-F |

## 12-element review matrix

| Element | Status | Finding |
|---|---|---|
| Title | Minor Revision | R5-A: “separating” can imply a performed decomposition although the result is documentary absence. |
| Abstract | Major Revision | R5-B, R5-F: numerical provenance, intervals, and the named supplement are not resolvable here. |
| Core claim | Accept | The no-record claim is scoped and does not infer non-implementation. |
| Contributions | Major Revision | R5-I: no evaluation establishes incremental audit value. |
| Hypotheses/questions | Accept | The two binary questions and falsifier are explicit. |
| Method/evidence design | Major Revision | R5-C, R5-F, R5-H: audit replay and predecessor measurement-state reconstruction fail. |
| Controls/statistical judgment | Major Revision | R5-B–R5-E: independence, interval, aggregation, and configuration defects remain. |
| Results | Major Revision | R5-B: cited uncertainty and trial distributions are not shown or recomputable. |
| Related work | Major Revision | R5-J: comparator selection is not reproducible. |
| Conclusion | Accept | It remains limited to the declared record. |
| Format | Minor Revision | R5-K: verification information is distributed across dense prose and tables. |
| Readability | Minor Revision | R5-K: the measurement provenance path requires repeated cross-page reconstruction. |

## Non-Accept findings

### R5-A — Rhetoric and precision exceed the performed decomposition (Minor Revision)

- **Exact PDF locator:** page 1, title and abstract’s “99.978% reduction”; page 5, Section V-A statement that the result is retained without reinterpretation; page 7, discussion that no new aggregate is produced.
- **Premise:** A documentary analysis that finds a missing measurement boundary should not sound as though it measured and separated both physical-path volumes; displayed precision should match directly inspectable inputs.
- **Reproducible counterexample:** Read only the title and first numerical sentence, then try to locate two separately measured network paths. The PDF later says the Group B counter/interface/link boundary and the Ceph-facing quantity are unreported. It also derives a three-decimal percentage from an “approximately 6.64 MiB” endpoint.
- **Failure chain:** active “separating” language + precise percentage -> reader infers a new physical decomposition -> later absence result is overlooked -> documentary result is mistaken for path measurement. Qualify the title as an evidence-record separation and label the percentage as the predecessor’s rounded report.

### R5-B — The invoked statistical evidence is neither displayed nor recomputable (Major Revision)

- **Exact PDF locator:** page 2, Section II-B statement of 100 independent trials; page 5, Section IV-D statement that confirmed measurements use 95% confidence intervals; page 6, Table III “100 independent trials; 95% confidence intervals.”
- **Premise:** Mentioning confidence intervals as experimental context requires the estimator, interval endpoints, underlying summaries, and data/provenance needed to recompute them.
- **Reproducible counterexample:** Attempt to calculate the interval for B1 duration, B3 volume, CPU, or memory from the PDF. No lower/upper endpoint, standard deviation/error, quantiles, estimator (t, bootstrap, normal, etc.), or trial vector is printed, and the named supplement is described as a source-interface inventory rather than a trial dataset.
- **Failure chain:** interval asserted but values/method absent -> uncertainty cannot be checked -> stability of the predecessor summary is unknowable -> quantitative context cannot support evidentiary weight. Print the inherited estimates and intervals with exact predecessor locators, or omit the statistical-control claim.

### R5-C — “Independent trials” and cache control are not operationally established (Major Revision)

- **Exact PDF locator:** page 6, Table III, “100 independent trials,” “page cache dropped before each trial,” and “result hash compared with a precomputed expected value.”
- **Premise:** Independence in a storage/network experiment depends on reset scope, cache layers, condition ordering, and correctness-test specification, not only trial count.
- **Reproducible counterexample:** Alternate B1 and B3 after a cold start versus run all B1 trials followed by all B3 trials while dropping only the gateway Linux page cache. Ceph OSD caches, device caches, client state, network queues, and runtime warm-up can differ between schedules. Both satisfy the printed description because the node(s), cache command/scope, ordering, warm-up, and hash algorithm/input are unspecified.
- **Failure chain:** ambiguous reset/order -> carry-over correlated with condition -> trials are not demonstrably independent -> interval interpretation and performance comparison can change. State randomization/blocking, warm-ups, exact reset commands and nodes, and correctness digest procedure.

### R5-D — Sampled resource measures have no reduction rule (Major Revision)

- **Exact PDF locator:** page 2, Section II-B list of duration, CPU, memory, transfer volume, and cumulative CPU cost; page 6, Table III “CPU and memory sampled every 200 ms.”
- **Premise:** A sampling period does not define a metric; the report must specify process/cgroup scope, clock alignment, missing-sample handling, and whether the result is mean, peak, integral, or terminal value.
- **Reproducible counterexample:** For samples `10%, 90%, 10%`, one implementation reports mean CPU 36.7%, another peak CPU 90%, and another integrates CPU-time. Each samples every 200 ms and complies with Table III, yet yields incomparable values. The same ambiguity applies to memory and “total cumulative CPU cost.”
- **Failure chain:** sampling without reduction semantics -> multiple valid summaries -> predecessor condition cannot be reconstructed -> resource-control claims are not auditable. Add the exact collectors, scopes, timestamps, and aggregation formulas.

### R5-E — Printed environment values do not close arithmetically or operationally (Major Revision)

- **Exact PDF locator:** page 6, Table III, Storage row (“four ... nodes,” “six 5.8-TB ... drives each,” “154-TB Ceph cluster”) and Execution software row (“runtime version not stated”).
- **Premise:** A reproduced environment table must reconcile inventory totals and identify the runtime on the data-operation path.
- **Reproducible counterexample:** The stated inventory totals `4 × 6 × 5.8 = 139.2 TB`, which does not equal the printed 154 TB even before three-way replication. No definition of raw/advertised/usable capacity bridges the 14.8-TB gap. Recreating the Wasmtime path also has no runtime version.
- **Failure chain:** conflicting capacity + unversioned runtime -> environment has multiple plausible reconstructions -> storage behavior and reproducibility differ -> quantitative context is unreliable. Reconcile capacity bases and supply the runtime version/configuration.

### R5-F — Neither the documentary corpus nor the numerical provenance is resolvable (Major Revision)

- **Exact PDF locator:** page 1, abstract’s final evidence-supplement sentence; page 2, named supplement paragraph; page 4, Section IV-A’s 18-file SHA-256 claim; page 5, Section IV-D’s predecessor-condition reconstruction.
- **Premise:** Decisive source files and inherited measurements must have persistent identifiers and locators reachable from the reviewed PDF.
- **Reproducible counterexample:** With only the PDF, attempt to obtain the supplement, enumerate the 18 files, verify one digest, or navigate to the exact predecessor table cell for an interval. The PDF supplies no supplement URL/DOI/archive accession/hash and no embedded manifest.
- **Failure chain:** artifacts cannot be resolved -> source and numeric provenance cannot be followed -> audit and quantitative statements cannot be independently checked -> reproducibility fails. Embed the decisive manifest/locators and cite an archived, hashed package.

### R5-H — The negative search has no measured sensitivity (Major Revision)

- **Exact PDF locator:** page 4, Section IV-A paragraphs listing search terms, two passes, and identity tracing.
- **Premise:** Binary absence findings require a documented search grammar and sensitivity control for synonyms, figures, structured fields, and reviewer interpretation.
- **Reproducible counterexample:** Put the required relation in a rasterized sequence diagram using only component IDs such as `gw0`, `osd.3`, and `req-17`. None of the stated labels/terms need occur as text. The PDF reports no OCR method, exact queries, positive controls, recall estimate, or independent coder that would expose the miss.
- **Failure chain:** unknown search sensitivity -> complete record may be missed -> missing-relation cell is produced -> binary answer can be false. Publish exact searches and a trace log, test them on seeded/known positives, and independently validate all decisive negatives.

### R5-I — Claimed methodological value has no outcome measure (Major Revision)

- **Exact PDF locator:** page 2, three contribution bullets; page 7, Section VII statement that the separated findings identify evidence needed for the roadmap.
- **Premise:** A new evidence decomposition should demonstrate better error detection, agreement, efficiency, or design decisions than an unstructured reading of the same papers.
- **Reproducible counterexample:** Ask reviewers with and without the proposed completeness predicates to audit a held-out system. The PDF provides no held-out case, baseline, accuracy measure, inter-rater agreement, time cost, or subsequent instrumentation design to predict a difference.
- **Failure chain:** contribution not evaluated -> practical effect is unknown -> terminology may be only a reframing -> novelty/significance cannot be judged. Evaluate the method on an independent corpus or user study.

### R5-J — Comparator selection is not repeatable (Major Revision)

- **Exact PDF locator:** page 3, Section III scope sentence; page 5, Table II caption “Closest related evidence”; pages 7–8, reference list.
- **Premise:** “Closest” is a quantitative/ordinal selection claim and requires a candidate set, search strategy, and ranking criterion.
- **Reproducible counterexample:** Search a different systems bibliography using the paper’s three themes and select any additional system with named storage paths and placement state. Because no databases, queries, dates, screening counts, or distance score are given, its inclusion/exclusion and rank cannot be adjudicated from the PDF.
- **Failure chain:** selection procedure absent -> comparator table depends on author recall -> stronger analogues/counterexamples may be omitted -> contribution framing can change. Replace “closest” with “selected” or report a systematic selection protocol.

### R5-K — Quantitative provenance is too distributed for efficient checking (Minor Revision)

- **Exact PDF locator:** page 1 abstract; page 2 Section II-B; page 5 Sections IV-D/V; page 6 Table III; page 7 Tables IV–V.
- **Premise:** A short audit paper should provide one traceable chain from each number to condition, boundary, statistic, and source locator.
- **Reproducible counterexample:** Trace `6.64 MiB`: its condition appears on pages 1–3 and 5, its environment on page 6, its boundary caveat on pages 4–5 and 7, but no stable evidence ID links these appearances to one exact source cell.
- **Failure chain:** distributed provenance -> repeated manual reconciliation -> condition or boundary can be dropped -> verification becomes error-prone. Add a compact evidence ledger with stable IDs, exact locators, units, statistics, and boundary status.
