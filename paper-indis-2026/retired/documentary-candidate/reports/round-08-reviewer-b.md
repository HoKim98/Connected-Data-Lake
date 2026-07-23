# Hostile Review Round 08 — Reviewer B

Verified PDF SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

The final independent round began from a newly verified frozen PDF, newly rendered all eight pages, and inspected them in page order. This is an end-to-end adversarial replication audit confined to the PDF.

## 51 milestone statuses

| # | Milestone | Status | Basis |
|---:|---|---|---|
| 1 | Title accurately describes a documentary study | Minor Revision | R8-I |
| 2 | Abstract bounds claims to public records | Accept | It repeatedly says “reports” and “inspected public interfaces.” |
| 3 | Abstract is self-contained for evidence verification | Major Revision | R8-B |
| 4 | Abstract states a complete network decision rule | Major Revision | R8-A |
| 5 | Problem statement separates traffic and placement | Accept | Page 1 clearly distinguishes these evidence types. |
| 6 | Network-gap classification follows its stated predicate | Major Revision | R8-A |
| 7 | Storage-gap classification follows a deterministic predicate | Major Revision | R8-D |
| 8 | Exact falsifier can be applied by another reviewer | Major Revision | R8-A, R8-D |
| 9 | Methodological novelty is demonstrated | Major Revision | R8-E |
| 10 | Practical significance is demonstrated | Major Revision | R8-E, R8-J |
| 11 | Research questions are explicit | Accept | Two binary questions appear on page 2. |
| 12 | Research questions have invariant answers across coders | Major Revision | R8-A, R8-D |
| 13 | Audited corpus can be reconstructed | Major Revision | R8-B |
| 14 | All claimed source hashes can be verified | Major Revision | R8-B |
| 15 | Every decisive result has an in-PDF source locator | Major Revision | R8-B, R8-H |
| 16 | Search queries are executable | Major Revision | R8-C |
| 17 | Visual/OCR search procedure is specified | Major Revision | R8-C |
| 18 | Search recall is measured | Major Revision | R8-C |
| 19 | Decisive negatives are independently coded | Major Revision | R8-C |
| 20 | Co-reference has a declared join key | Major Revision | R8-D |
| 21 | Dataset state and invocation have temporal scope | Major Revision | R8-D |
| 22 | Supplier set has range/service semantics | Major Revision | R8-D |
| 23 | Equivalent provenance encodings are admissible | Major Revision | R8-D |
| 24 | Metric boundary is a formal required network field | Major Revision | R8-A |
| 25 | Network completeness definition is internally consistent | Major Revision | R8-A |
| 26 | Logical arrows are not treated as measured paths | Accept | Section IV-B expressly prevents this inference. |
| 27 | Physical same-node criterion is stated | Accept | Page 2 defines no-additional-hop co-location. |
| 28 | Audit method has a known-positive control | Major Revision | R8-E |
| 29 | Audit method has a held-out replication case | Major Revision | R8-E |
| 30 | Contribution is compared with a baseline review | Major Revision | R8-E |
| 31 | Predecessor trial count is reported | Accept | Table III gives 100 independent trials. |
| 32 | Predecessor trial independence is auditable | Major Revision | R8-F |
| 33 | Confidence-interval method and endpoints are shown | Major Revision | R8-F |
| 34 | Raw/summary statistics can be recomputed | Major Revision | R8-F |
| 35 | Storage configuration is arithmetically consistent | Major Revision | R8-F |
| 36 | Execution runtime is versioned | Minor Revision | R8-F |
| 37 | Table III is a complete reproducibility capsule | Major Revision | R8-F |
| 38 | Result cells link directly to evidence | Major Revision | R8-B, R8-H |
| 39 | Table IV has stable evidence identifiers/locators | Major Revision | R8-H |
| 40 | Table V is a typed, machine-applicable schema | Major Revision | R8-D, R8-H |
| 41 | Figure 1 edges have per-edge source provenance | Major Revision | R8-H |
| 42 | Related-work selection is reproducible | Major Revision | R8-G |
| 43 | Related-work exclusions are outcome-independent | Major Revision | R8-G |
| 44 | Comparators receive the focal evidence standard | Major Revision | R8-G |
| 45 | Hidden/private telemetry limitation is explicit | Accept | Sections IV-A and VII state it clearly. |
| 46 | Limitations cover selection, coding, and construct validity | Major Revision | R8-C, R8-E, R8-G |
| 47 | Conclusion remains corpus-bounded | Accept | Page 8 says the record, not implementation, is bounded. |
| 48 | Conclusion’s roadmap-utility claim is validated | Major Revision | R8-J |
| 49 | Numbered references support named systems | Accept | Twenty-four references are present. |
| 50 | Layout enables efficient hostile verification | Minor Revision | R8-I |
| 51 | Evidence artifact has a persistent verifiable identity | Major Revision | R8-B |

## 12-element review matrix

| Element | Status | Finding |
|---|---|---|
| Title | Minor Revision | R8-I: it reads as an accomplished separation more than a documentary gap audit. |
| Abstract | Major Revision | R8-A, R8-B: predicate inconsistency and unresolved evidence prevent self-contained verification. |
| Core claim | Major Revision | R8-A, R8-D: network and storage classification rules are not deterministic as written. |
| Contributions | Major Revision | R8-E: no positive control, baseline, or independent case validates the decomposition. |
| Hypotheses/questions | Major Revision | R8-A, R8-D: coder choices can change both binary answers. |
| Method/evidence design | Major Revision | R8-B–R8-E: evidence, search, semantics, and controls do not support replication. |
| Controls/statistical judgment | Major Revision | R8-C, R8-E, R8-F: documentary and inherited quantitative controls are incomplete. |
| Results | Major Revision | R8-A, R8-D, R8-H: decision predicates and evidence traceability are insufficient. |
| Related work | Major Revision | R8-G: selection and evidentiary standards are asymmetric. |
| Conclusion | Major Revision | R8-J: corpus calibration is sound, but asserted roadmap utility is unvalidated. |
| Format | Minor Revision | R8-H, R8-I: dense tables and missing stable evidence IDs slow audit. |
| Readability | Minor Revision | R8-I: compressed first-page prose and repeated cross-page definitions impose avoidable burden. |

## Non-Accept findings

### R8-A — The network result relies on a field omitted from its formal completeness predicate (Major Revision)

- **Exact PDF locator:** page 2, binary network question requiring same condition, named endpoints, quantity, and unit; page 4, Section IV-A repeating those four elements and adding that an unstated metric boundary cannot associate a quantity with endpoints; pages 4–5, Sections IV-B/V-B rejecting Group B because counter/interface/link boundary is unstated.
- **Premise:** A binary decision rule must list every field whose absence causes rejection and apply the same rule in its falsifier.
- **Reproducible counterexample:** Create a record with condition B3, named client and server endpoints, `6.64 MiB`, and units, but no counter/interface/link location. It satisfies the four enumerated elements and therefore should falsify the network gap; under the later metric-boundary rule it remains incomplete. Both outcomes follow the PDF.
- **Failure chain:** formal predicate omits measurement boundary -> one record both passes and fails -> coder choice determines result -> network gap is not reproducibly falsifiable. Add instrumentation/boundary and aggregation scope as explicit required fields and restate the falsifier.

### R8-B — End-to-end replication stops at an unresolvable supplement (Major Revision)

- **Exact PDF locator:** page 1 abstract’s final sentence; page 2 paragraph naming *Source Evidence for the Connectable-to-Connected Gap*; page 4, Section IV-A claim of 18 public-interface files fixed by SHA-256 and exact locators.
- **Premise:** The frozen PDF must provide or persistently identify the corpus manifest and evidence package on which all negative findings depend.
- **Reproducible counterexample:** Begin with the PDF and attempt to (1) retrieve the supplement, (2) list the 18 files, (3) verify any per-file hash, and (4) inspect the exact locator supporting a negative Table IV/V cell. The PDF contains no supplement URL, DOI, repository/version, archive accession, supplement hash, or embedded manifest.
- **Failure chain:** evidence artifact unresolved -> corpus and locators unavailable -> search/classification cannot be replayed -> all central negative findings remain unverifiable. Embed the decisive ledger and cite a durable archive with immutable identifier and digest.

### R8-C — The two-pass audit is not an executable or sensitivity-tested protocol (Major Revision)

- **Exact PDF locator:** page 4, Section IV-A, full-text/visual search term list, two passes, identity tracing, and exact-locator update rule.
- **Premise:** A hostile absence audit needs literal queries/traversal rules, OCR/visual procedure, known-positive recall tests, and independent recoding of decisive negatives.
- **Reproducible counterexample:** Place the complete relation in a raster diagram using only `req-7`, `pg-12`, and `osd.3`, with identity edges encoded through UUIDs. No listed natural-language term need match. The PDF provides no OCR engine/settings, regex/query set, alias rules, transitive-join depth, seeded positives, recall value, second coder, or adjudication record.
- **Failure chain:** search/coding sensitivity unknown -> valid relation may be missed twice by the same process -> absence recorded -> binary core claim can be false. Publish executable audit materials and independent validation.

### R8-D — The storage falsifier is under-specified at every decisive join (Major Revision)

- **Exact PDF locator:** page 1 abstract’s storage requirements; page 2 storage question/falsifier; page 4 Section IV-A supplier-set rule; page 6 Sections VI-A/VI-B; page 7 Table V.
- **Premise:** A record proving binding-to-invocation placement needs typed identity, version/time, byte/object range, and a distinction between configured, eligible, acting, and actually serving suppliers.
- **Reproducible counterexample:** A binding named `logs` is reused after the dataset changes; three Ceph replicas exist, one OSD serves the first read, and a cached second read contacts none. The PDF does not state which dataset-version key joins the invocation or whether the supplier set is three replicas, one actual OSD, eligible nodes, devices, or empty for the cached read.
- **Failure chain:** join and supplier semantics ambiguous -> multiple incompatible records all satisfy the prose -> falsifier outcome varies -> storage-gap result is not deterministic. Provide a typed schema, canonical keys, temporal/range scope, and separate placement/service/cache relations.

### R8-E — The audit has no positive control and its negative case is structurally selected (Major Revision)

- **Exact PDF locator:** page 2 statements that the predecessor papers have no shared dataset, binding, or invocation and add no integrated pipeline; page 5 Section IV-C saying no shared operational instance is reported; page 2 contribution bullets.
- **Premise:** A proposed binary audit method needs a known complete instance and a near-miss to show that it discriminates evidence quality rather than merely restating that independent systems were never integrated.
- **Reproducible counterexample:** Pair any independent logical-storage paper with an unrelated gateway benchmark, then demand an exact shared invocation record. The expected answer is negative before source search. No positive integrated system, held-out case, baseline checklist, or accuracy/agreement outcome appears in the PDF.
- **Failure chain:** case selection entails missing join -> negative finding offers little test of method -> no positive/control validates the schema -> novelty and practical utility remain unsupported. Validate on complete and partial instances or frame the work as requirements elicitation rather than a demonstrated method.

### R8-F — The inherited experimental capsule contains unreconciled quantitative gaps (Major Revision)

- **Exact PDF locator:** page 2 Section II-B’s 100 independent trials; page 5 Section IV-D’s 95% confidence-interval statement; page 6 Table III storage, execution-software, and workload/control rows.
- **Premise:** Even when reproducing rather than rerunning a predecessor, the paper must not present an internally inconsistent configuration or invoke statistical controls without inspectable values/methods.
- **Reproducible counterexample:** The drive inventory yields `4 × 6 × 5.8 TB = 139.2 TB`, not the reported 154-TB cluster. The PDF also shows no CI estimator/endpoints or dispersion/raw trials, does not establish reset/order independence, and says the runtime version is unstated.
- **Failure chain:** capacity conflict + missing uncertainty/state/runtime -> predecessor environment and stability cannot be reconstructed -> inherited result cannot be quantitatively audited -> Table III does not meet its reproducibility role. Reconcile capacity, print exact inherited statistics/locators, and state missing configuration as limitations rather than a complete capsule.

### R8-G — Related evidence is selected and judged asymmetrically (Major Revision)

- **Exact PDF locator:** page 3 Section III inclusion rule and exclusion of interface-only data-lake papers without the desired records; page 5 Table II “Closest related evidence”; page 4 Section IV-A’s strict focal audit.
- **Premise:** Comparators must be selected independently of whether they exhibit the desired evidence and must receive the same complete-relation test as focal papers.
- **Reproducible counterexample:** A near-peer interface-only data lake with the same missing path/placement records is excluded by rule, while systems with favorable records are retained. Table II then labels grouped systems “already established” without showing the focal condition/endpoints/quantity/unit or binding/state/invocation/host/supplier completeness and exact locators.
- **Failure chain:** outcome-conditioned exclusion + looser positive standard -> comparator set is biased -> gap significance and novelty boundary are inflated -> related-work conclusion is not reproducible. Include all near peers and audit every system under one per-element protocol.

### R8-H — Results lack a direct evidence ledger (Major Revision)

- **Exact PDF locator:** page 3 Figure 1 and Table I; page 5 Table II; page 7 Tables IV and V.
- **Premise:** Every synthesized edge and result cell in a document-audit paper should carry a stable evidence ID linked to source file, digest, locator, excerpt/field, and classification decision.
- **Reproducible counterexample:** Select the Table V “Storage-supplier record” absence or Figure 1’s dashed input relation and attempt to navigate directly to the source record that was inspected. The caption/cell provides neither evidence ID nor exact predecessor/supplement locator, so the reader must trust narrative assertions or an unavailable supplement.
- **Failure chain:** synthesis detached from source identifiers -> per-cell verification impossible -> classification errors cannot be localized -> figures/tables become assertions rather than audit outputs. Add an in-PDF evidence ledger and cite IDs in every row/edge.

### R8-I — Presentation is too compressed for its verification task (Minor Revision)

- **Exact PDF locator:** page 1, long bold two-column abstract and large funding block; pages 5–7, dense Tables II–V with small text and long caption definitions.
- **Premise:** A paper centered on record-level distinctions should prioritize a short claim/evidence map and legible tables at normal print scale.
- **Reproducible counterexample:** Try to verify the two binary questions without cross-page notes. Definitions and caveats are repeated across the abstract, Sections IV–VII, and four dense tables; table cells lack stable IDs, while the abstract compresses method, results, limitations, and related work into one block.
- **Failure chain:** density and repetition -> high lookup load -> boundary or identity qualifier is dropped -> reader reaches an incorrect interpretation. Shorten the abstract, move funding appropriately, enlarge/simplify tables, and centralize definitions/evidence IDs.

### R8-J — The roadmap-utility conclusion is asserted rather than observed (Major Revision)

- **Exact PDF locator:** page 2 third contribution bullet; page 7 discussion paragraphs connecting findings to Accelerated Data Transfer, Direct Node Access, and the “Decentralized Page Group”; page 8 final sentence.
- **Premise:** Claiming that an evidence decomposition supplies what is “needed to continue” a roadmap requires a demonstrated design, instrumentation, or decision outcome.
- **Reproducible counterexample:** Attempt to implement one roadmap direction from the PDF. It states desired records but supplies no event schema, collection overhead, retention/privacy policy, query, controller integration, or experiment showing that collecting those records enables a decision.
- **Failure chain:** evidence requirement named -> no implemented instrumentation/use -> roadmap effect untested -> conclusion exceeds demonstrated documentary result. Rephrase as proposed requirements or add an implementation/decision case study.
