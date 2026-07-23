# Hostile Review Round 04 — Reviewer B

Verified PDF SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

This round was performed from a fresh rendering of all eight pages, inspected in page order. Judgments below are confined to the frozen PDF.

## 51 milestone statuses

| # | Milestone | Status | Basis |
|---:|---|---|---|
| 1 | Title identifies the subject | Accept | The title names both the connected-data-lake subject and the evidence gap. |
| 2 | Title avoids a claim broader than the paper | Accept | “Connectable-to-connected” matches the documentary scope. |
| 3 | Abstract is self-contained | Major Revision | R4-B |
| 4 | Abstract states a bounded claim | Accept | It expressly limits the result to the examined public record. |
| 5 | Problem motivation is explicit | Accept | Page 2 distinguishes deployable components from a recorded connected execution. |
| 6 | Core claim is falsifiable | Accept | Page 2 gives an explicit co-referenced-record falsifier. |
| 7 | Core claim is scope-calibrated | Accept | “Not reported” is repeatedly distinguished from “not implemented.” |
| 8 | Novelty is demonstrated | Major Revision | R4-E |
| 9 | Claimed contribution has measured utility | Major Revision | R4-E |
| 10 | Key evidence terms are category-consistent | Major Revision | R4-C |
| 11 | Research questions are explicit | Accept | Page 2 poses two binary questions. |
| 12 | Research questions map to the conclusion | Accept | The conclusion answers the network and storage questions separately. |
| 13 | Audited corpus is independently identifiable | Major Revision | R4-B |
| 14 | Choice of authoritative predecessor versions is stated | Accept | Section IV-A names final publication versions as authoritative. |
| 15 | Documentary search is executable from the PDF | Major Revision | R4-D |
| 16 | Search recall is tested | Major Revision | R4-D |
| 17 | Evidence coding has an independence check | Major Revision | R4-D |
| 18 | Corpus exclusion rules are stated | Accept | Generated artifacts, private state, and internal telemetry are expressly excluded. |
| 19 | Negative-evidence language is disciplined | Accept | Section IV-A confines absence to the declared corpus. |
| 20 | Exact source locators are present in the PDF | Major Revision | R4-B |
| 21 | Named evidence supplement is resolvable from the PDF | Major Revision | R4-B |
| 22 | Evidence audit is reproducible from the PDF alone | Major Revision | R4-B, R4-D |
| 23 | Figure 1 distinguishes observations from missing relations | Minor Revision | R4-A |
| 24 | Table I uses a single semantic type per column | Minor Revision | R4-C |
| 25 | Table II’s comparator basis is reproducible | Major Revision | R4-G |
| 26 | Table V reports records rather than absence placeholders | Major Revision | R4-C |
| 27 | Every negative claim is directly traceable | Major Revision | R4-B |
| 28 | Network completeness predicate is defined | Accept | Endpoint, condition, quantity, and unit are enumerated. |
| 29 | Storage completeness predicate is defined | Accept | Binding, dataset state, invocation, host, and supplier set are enumerated. |
| 30 | “Co-referenced” has an identity-safe join rule | Major Revision | R4-H |
| 31 | Metric-boundary rule is explicit | Accept | Section IV-A says an unstated boundary cannot associate a quantity with endpoints. |
| 32 | Set-valued supplier requirement is explicit | Accept | The method and conclusion consistently require the supplying set. |
| 33 | Trial count is reported | Accept | Table III reports 100 trials. |
| 34 | Claimed confidence intervals are displayed | Major Revision | R4-F |
| 35 | Dispersion can be audited | Major Revision | R4-F |
| 36 | Resource-sampling interval is reported | Accept | Table III states 200 ms. |
| 37 | Hardware configuration is internally consistent | Major Revision | R4-F |
| 38 | Software/runtime configuration is complete | Minor Revision | R4-F |
| 39 | Logical and physical architecture are distinguished | Accept | Figure 1 and Sections IV-B/VI distinguish logical arrows from measured paths. |
| 40 | Network endpoints are not inferred from logical arrows | Accept | Section IV-B explicitly rejects that inference. |
| 41 | Storage capacity arithmetic is auditable | Major Revision | R4-F |
| 42 | Results distinguish reproduced summaries from reruns | Accept | Section IV-C says it reproduces rather than reruns predecessor results. |
| 43 | Alternative implementation possibilities are acknowledged | Accept | Section VII notes that internal telemetry may contain the missing relations. |
| 44 | Causal language is restrained | Accept | The paper makes a documentary, not causal-performance, claim. |
| 45 | “Closest related evidence” is justified | Major Revision | R4-G |
| 46 | Related-work coverage is reproducible | Major Revision | R4-G |
| 47 | Limitations match the method boundary | Accept | Public artifacts and non-implementation inference limits are explicit. |
| 48 | Conclusion remains within the declared corpus | Accept | Page 8 repeats the corpus-bounded formulation. |
| 49 | Bibliographic references are present and numbered | Accept | Pages 7–8 provide 24 numbered references. |
| 50 | Presentation supports rapid verification | Minor Revision | R4-I |
| 51 | Evidence artifact persistence is established | Major Revision | R4-B |

## 12-element review matrix

| Element | Status | Finding |
|---|---|---|
| Title | Accept | Accurately scopes the paper as an evidence-gap study. |
| Abstract | Major Revision | R4-B: the decisive evidence is delegated to an unresolved supplement. |
| Core claim | Major Revision | R4-H: falsifiability is stated, but record identity/co-reference is not operationally safe. |
| Contributions | Major Revision | R4-E: utility and novelty of the schema/checklist are asserted rather than demonstrated. |
| Hypotheses/questions | Accept | Two binary questions and a falsifier are explicit. |
| Method/evidence design | Major Revision | R4-B, R4-D: corpus reconstruction and search replay are not possible from the PDF. |
| Controls/statistical judgment | Major Revision | R4-D, R4-F: no recall/independence control; quantitative reporting has audit gaps. |
| Results | Major Revision | R4-C: Table V conflates a record with the absence of that record. |
| Related work | Major Revision | R4-G: the “closest” comparison lacks a reproducible candidate search and selection. |
| Conclusion | Accept | Properly limited to the declared public corpus. |
| Format | Minor Revision | R4-A, R4-I: visual semantics and table density impede verification. |
| Readability | Minor Revision | R4-I: compressed prose and dense tables raise the parsing burden. |

## Non-Accept findings

### R4-A — Figure 1 makes absent joins look like topology (Minor Revision)

- **Exact PDF locator:** page 3, Figure 1 and its caption, especially the dashed arrows labelled as unreported relations.
- **Premise:** A synthesis diagram used as negative evidence must make “relation not found in the corpus” visually distinct from an architectural edge that exists but lacks a measurement.
- **Reproducible counterexample:** Hide the caption, give the figure to a reader, and ask which components are connected in the depicted system. The dashed arrows still connect concrete boxes and can be read as hypothesized or unmeasured topology rather than as failed documentary joins.
- **Failure chain:** edge-like glyph -> topological interpretation -> absent record becomes presumed system relation -> documentary finding is stronger than its source evidence. Use non-edge absence marks or a separate missing-relations panel.

### R4-B — The decisive evidence package cannot be resolved from the frozen PDF (Major Revision)

- **Exact PDF locator:** page 1, abstract, final sentence; page 2, contribution paragraph naming *Source Evidence for the Connectable-to-Connected Gap*; page 4, Section IV-A, statement that 18 public-interface files and SHA-256 values are in the supplement.
- **Premise:** A paper whose central result is a document audit must identify the audited artifacts, hashes, and locators in a durable way available to a reader of the reviewed object.
- **Reproducible counterexample:** Start with only this PDF and attempt to retrieve one of the 18 files or verify one quoted source location. The PDF provides a supplement title but no embedded manifest, content hash for the supplement, repository identifier, URL, DOI, or archival accession from which the named package can be resolved.
- **Failure chain:** supplement is unresolved -> corpus membership cannot be reconstructed -> negative observations cannot be checked -> core evidence claim is not independently reproducible. Put the manifest and decisive locators in the PDF and give the archived supplement a persistent identifier plus hash.

### R4-C — Synthesis tables mix records, requirements, roadmap directions, and absences (Major Revision)

- **Exact PDF locator:** page 3, Table I, column “Remaining Connected direction”; page 7, Table V, row “Storage-supplier record,” including “No set retained” and “Set ... not reported.”
- **Premise:** A table column or row presented as a record inventory must have one semantic type; an absent record is not itself a record.
- **Reproducible counterexample:** Convert Table V into a database with one row per retained record. The “Storage-supplier record” row has no underlying record identifier and contains only statements of non-retention/non-reporting, so it cannot be instantiated without inventing a null placeholder. Table I likewise puts prospective system directions and documentary evidence requirements in the same column.
- **Failure chain:** heterogeneous cell meanings -> readers cannot tell observation from requirement -> counts/joins over the table are undefined -> the proposed evidence schema cannot be mechanically applied. Separate observed records, missing required records, and future directions.

### R4-D — Search and coding have no false-negative or observer control (Major Revision)

- **Exact PDF locator:** page 4, Section IV-A, paragraphs describing label searches, the expanded term list, two passes, identity tracing, and the “not reported” rule.
- **Premise:** A negative full-text/visual audit needs an executable search specification plus a control for missed terminology, OCR/figure text, and reviewer coding decisions.
- **Reproducible counterexample:** Add a source record that expresses a supplying device set only as `OSD.1–OSD.3` in a raster figure and never uses the listed words “device,” “daemon,” or “replica.” The described protocol gives no search strings/regexes, OCR procedure, seeded-positive recall test, second coder, or disagreement process showing that this record would be found and classified.
- **Failure chain:** unmeasured recall/coding variance -> plausible record missed -> absence cell recorded -> binary gap answer flips. Publish the exact queries and trace log, seed known positives, and independently recode the decisive negatives.

### R4-E — The contribution’s incremental utility is not demonstrated (Major Revision)

- **Exact PDF locator:** page 2, three contribution bullets; page 7, Section VII discussion of records and relations.
- **Premise:** A proposed evidence schema/checklist is a contribution only if it changes audit accuracy, agreement, effort, or system observability relative to an ordinary source review.
- **Reproducible counterexample:** Give the same predecessor papers to two groups, one using the proposed record requirements and one simply asked whether endpoints and storage suppliers are documented. The PDF reports no such comparison, annotation-agreement result, worked external case, or implementation that would distinguish the claimed method from a restated checklist.
- **Failure chain:** no baseline/test -> incremental effect unknown -> novelty and practical value cannot be separated from terminology -> contribution strength is unsupported. Add a blinded audit comparison or an independent case study with measurable outcomes.

### R4-F — Quantitative configuration and uncertainty are not internally auditable (Major Revision)

- **Exact PDF locator:** page 5, Section V statement about 95% confidence intervals over 100 trials; page 6, Table III rows for four storage nodes, six 5.8-TB drives per node, 154-TB Ceph cluster, software/runtime, and trial reporting.
- **Premise:** Reproduced quantitative context must preserve internally consistent capacity accounting and expose the uncertainty values it invokes.
- **Reproducible counterexample:** Multiply the printed drive inventory: `4 × 6 × 5.8 TB = 139.2 TB`, not 154 TB. Then search the result tables for the numerical lower/upper 95% interval or dispersion values promised in Section V; they are not displayed. The runtime version is also unstated.
- **Failure chain:** inconsistent capacity + missing interval endpoints/runtime -> environment and uncertainty cannot be reconstructed -> quantitative context cannot be checked or compared -> reproduced evidence may be misread as a verified experiment. Reconcile raw/usable/nominal units, print interval estimates, and identify the runtime.

### R4-G — “Closest related evidence” is a non-reproducible selection claim (Major Revision)

- **Exact PDF locator:** page 3, Section III inclusion description; page 5, Table II caption “Closest related evidence”; pages 7–8, references.
- **Premise:** A superlative comparator claim requires a candidate universe, search date/query, screening trail, and explicit distance rule.
- **Reproducible counterexample:** Ask a second reviewer to repeat the selection using the stated themes (storage-side execution, placement, or network-storage path). The PDF provides no database/query, time window, candidate count, exclusion list, or scoring rule, so another plausible primary system can be selected without contradicting the method.
- **Failure chain:** candidate set undefined -> “closest” depends on reviewer memory -> comparison table may omit stronger counterevidence -> novelty and gap framing are unstable. Replace the superlative or publish a reproducible search and ranking protocol.

### R4-H — “Co-referenced record” lacks an identity-safe join definition (Major Revision)

- **Exact PDF locator:** page 2, explicit falsifier (“exact co-referenced record”); page 4, Section IV-A identity-tracing description; page 7, Table V’s binding/invocation/supplier fields.
- **Premise:** A binary falsifier based on co-reference must say which identifiers, scope, and temporal equality prove that fields describe the same execution rather than similarly named objects.
- **Reproducible counterexample:** Construct two logs with the same dataset label and host name, one from run A containing the invocation and one from run B containing the supplier set. The PDF does not specify whether label equality, document proximity, timestamp overlap, run UUID, or provenance edges control the join, so the same pair can either falsify or preserve the gap.
- **Failure chain:** join key unspecified -> cross-run records may be merged or valid records rejected -> binary classification becomes reviewer-dependent -> core claim is not deterministically falsifiable. Define required stable identifiers, time scope, and admissible provenance edges.

### R4-I — Compression impedes evidence checking (Minor Revision)

- **Exact PDF locator:** page 1, dense abstract; pages 5–7, Tables II–V and adjacent small-type prose.
- **Premise:** An audit paper should optimize for rapid source-to-claim checking, not merely fit all distinctions into compact prose and tables.
- **Reproducible counterexample:** Attempt to trace the network and storage predicates while reading at normal print scale. Required elements are repeated across the abstract, methods, and several tightly set tables, while finding identifiers or direct locator references are absent from result cells.
- **Failure chain:** high visual/verbal density -> cross-page lookup burden -> relation between rule, source, and negative cell is easy to lose -> verification errors become more likely. Shorten the abstract and give result rows stable evidence IDs with direct locators.
