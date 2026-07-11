# Hostile Review Round 07 — Reviewer B

Verified PDF SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

This round used a fresh rendering and page-order inspection of all eight pages. It independently audits literature selection, comparison fairness, novelty positioning, and disclosed limitations using only the frozen PDF.

## 51 milestone statuses

| # | Milestone | Status | Basis |
|---:|---|---|---|
| 1 | Title is intelligible without the predecessor papers | Accept | It states the two dimensions and programmable-data-lake setting. |
| 2 | Title is neutral about novelty | Accept | It does not claim “first” or “best.” |
| 3 | Abstract distinguishes prior results from this analysis | Accept | It says the B1–B3 result is preserved. |
| 4 | Abstract discloses literature-selection limits | Major Revision | R7-A, R7-B |
| 5 | Motivation situates the gap among adjacent systems | Accept | Pages 3–4 cover storage functions, placement, and coordination. |
| 6 | Core claim is scoped to the two-paper corpus | Accept | “Declared corpus” and “not reported” are explicit. |
| 7 | Core claim is independently adjudicated | Major Revision | R7-E |
| 8 | Novelty relative to prior evidence-audit methods is established | Major Revision | R7-F |
| 9 | Significance relative to common reporting practice is established | Major Revision | R7-B, R7-F |
| 10 | Contribution does not overclaim new mechanisms | Accept | Page 2 expressly disclaims a new mechanism or benchmark. |
| 11 | Research questions are explicit | Accept | Page 2 provides two binary questions. |
| 12 | Research questions are not selected after seeing the outcome | Major Revision | R7-E |
| 13 | Related-work inclusion criteria are stated | Accept | Three topical inclusion dimensions appear on page 3. |
| 14 | Related-work search sources are stated | Major Revision | R7-A |
| 15 | Related-work query and date are stated | Major Revision | R7-A |
| 16 | Candidate and screening counts are stated | Major Revision | R7-A |
| 17 | “Closest” has a distance/ranking rule | Major Revision | R7-A |
| 18 | Exclusions are outcome-independent | Major Revision | R7-B |
| 19 | Interface-only near peers remain visible | Major Revision | R7-B |
| 20 | Positive and negative comparator cases are represented | Major Revision | R7-B |
| 21 | Comparator evidence receives the same completeness test | Major Revision | R7-C |
| 22 | Related-system claims have exact source locators | Major Revision | R7-C |
| 23 | Grouped Table II rows preserve per-system attribution | Major Revision | R7-D |
| 24 | Execution-placement meanings are normalized | Major Revision | R7-D |
| 25 | Network-observation meanings are normalized | Major Revision | R7-D |
| 26 | Data-placement-record meanings are normalized | Major Revision | R7-D |
| 27 | “Already established” claims are directly demonstrated | Major Revision | R7-C, R7-D |
| 28 | Offload-location novelty exclusion is justified per system | Major Revision | R7-D |
| 29 | Central predecessor versions are identified | Accept | References [4] and [5] are clear. |
| 30 | Same-author relationship is visible bibliographically | Accept | Current authors match references [4] and [5]. |
| 31 | Same-author audit is independently checked | Major Revision | R7-E |
| 32 | Coding disagreements are reported | Major Revision | R7-E |
| 33 | Corpus construction is independently reproducible | Major Revision | R7-G |
| 34 | Search recall is measured | Major Revision | R7-H |
| 35 | Negative entries have a second-reader control | Major Revision | R7-E, R7-H |
| 36 | Public/private evidence boundary is explicit | Accept | Private state and internal telemetry are excluded. |
| 37 | Documentary absence is not equated with non-implementation | Accept | The limitation is repeated in methods, discussion, and conclusion. |
| 38 | Source-level related-work evidence is archived | Major Revision | R7-C, R7-G |
| 39 | Novelty claim has an external case study | Major Revision | R7-F |
| 40 | Novelty claim has a baseline comparison | Major Revision | R7-F |
| 41 | Limitations discuss literature-selection bias | Major Revision | R7-I |
| 42 | Limitations discuss author/coder dependence | Major Revision | R7-I |
| 43 | Limitations discuss abstraction heterogeneity | Major Revision | R7-I |
| 44 | Quantitative context is secondary to the documentary claim | Accept | The paper says it reproduces rather than reruns Group B. |
| 45 | Comparator table avoids evaluative shorthand | Minor Revision | R7-J |
| 46 | References cover all named systems | Accept | Named systems are associated with numbered citations. |
| 47 | References provide persistent identifiers consistently | Minor Revision | R7-J |
| 48 | Conclusion is limited to the declared corpus | Accept | Page 8 explicitly bounds the record. |
| 49 | Conclusion’s roadmap implication is empirically supported | Major Revision | R7-F |
| 50 | Literature-to-claim traceability is readable | Minor Revision | R7-J |
| 51 | Evidence supplement is persistently resolvable | Major Revision | R7-G |

## 12-element review matrix

| Element | Status | Finding |
|---|---|---|
| Title | Accept | Clear and not framed as a priority claim. |
| Abstract | Major Revision | R7-A, R7-B: selection scope and outcome-conditioned exclusions are absent. |
| Core claim | Major Revision | R7-E: the same-author negative audit has no independent adjudication. |
| Contributions | Major Revision | R7-F: novelty and roadmap value lack a baseline or external validation. |
| Hypotheses/questions | Major Revision | R7-E: no preregistration or independent formulation addresses hindsight risk. |
| Method/evidence design | Major Revision | R7-A–R7-C, R7-G, R7-H: comparator and source-audit procedures are asymmetric and unreproducible. |
| Controls/statistical judgment | Major Revision | R7-E, R7-H: no independent coder, disagreement, or recall control. |
| Results | Major Revision | R7-C: related positive claims are not subjected to the same exact-record standard as focal negatives. |
| Related work | Major Revision | R7-A–R7-D: selection, exclusion, attribution, and normalization defects are material. |
| Conclusion | Major Revision | R7-F: the roadmap-utility implication is not demonstrated. |
| Format | Minor Revision | R7-J: grouped evaluative cells and inconsistent identifier detail hinder checking. |
| Readability | Minor Revision | R7-J: exact support for broad comparative statements is hard to locate. |

## Non-Accept findings

### R7-A — “Closest related evidence” has no reproducible search or ranking (Major Revision)

- **Exact PDF locator:** page 3, Section III opening inclusion sentence; page 5, Table II caption “Closest related evidence”; pages 7–8, references.
- **Premise:** A superlative literature subset requires databases/sources, query strings, date window, deduplication, screening counts, and a distance rule.
- **Reproducible counterexample:** Give the stated three themes to two reviewers and ask each to produce the “closest” five systems. With no search venue, query, date, candidate list, or scoring dimensions, both can return disjoint but defensible sets and neither can be rejected from the PDF.
- **Failure chain:** candidate universe undefined -> selection depends on author familiarity -> omitted systems may alter novelty/boundary claims -> related-work support is not reproducible. Replace “closest” with “selected examples” or report a systematic protocol and ranking.

### R7-B — The exclusion rule conditions on the evidence outcome (Major Revision)

- **Exact PDF locator:** page 3, Section III: “Interface-only data-lake papers without those records are outside scope.”
- **Premise:** To estimate whether an evidence gap is distinctive or common, comparator inclusion cannot require that the desired records already be present.
- **Reproducible counterexample:** Consider a data-lake paper architecturally closer to Connectable/Connected but exposing only interfaces and no physical path record. The printed rule excludes it precisely because it shares the focal gap, while retaining systems that expose placement/path evidence.
- **Failure chain:** negative comparators excluded -> retained corpus enriched for positive records -> “related systems already establish” narrative becomes inevitable -> significance and uniqueness of the focal gap cannot be judged. Include near peers regardless of outcome and report positive/partial/negative completeness uniformly.

### R7-C — Focal papers and favorable comparators are judged under asymmetric evidence standards (Major Revision)

- **Exact PDF locator:** pages 3–5, Section III and Table II statements that systems “already establish” records; page 4, Section IV-A’s strict two-pass, exact-locator, identity-tracing method applied to references [4] and [5].
- **Premise:** A comparative claim must apply the same definition of complete, co-referenced evidence to every system used to establish prior art.
- **Reproducible counterexample:** Apply the focal storage predicate—binding, state, invocation, execution host, and actual supplying set—to a Table II system that is summarized only as having device performance or a versioned file-block mapping. The table does not show all required elements or exact co-reference, yet labels the relevant record/path “already established.”
- **Failure chain:** strict standard for focal negatives + summary standard for comparator positives -> unequal classification threshold -> apparent precedent and novelty boundary are biased -> comparison is not fair. Audit all comparators with the same schema and locators, or narrow the positive claims.

### R7-D — Grouped comparator rows erase attribution and semantic differences (Major Revision)

- **Exact PDF locator:** page 5, Table II, particularly grouped rows “Shredder; XRP,” “Skyhook,” “AIDE; Fusion,” “BPF-oF; DDS,” “DockerSSD; OffloadFS,” and “RackBlox; Scalio; Wang et al.”
- **Premise:** Each cited system must have its own evidence row when columns make system-specific claims about execution, observation, placement, and novelty.
- **Reproducible counterexample:** In the last row, try to assign “device, cache, queue, and drive state” and “network/storage state or named path segments” separately to RackBlox, Scalio, and Wang et al. The grouped cell supplies no per-system mapping; a reader cannot tell whether every system supports every phrase or the row is a union.
- **Failure chain:** union summaries -> features leak across citations -> individual systems appear more complete than evidenced -> novelty exclusions may be erroneous. Split rows and provide per-cell citation locators plus normalized definitions.

### R7-E — A same-author documentary audit has no independence safeguard (Major Revision)

- **Exact PDF locator:** page 1 author line; page 8 references [4] and [5], whose authors are H. Kim and J. Kim; page 4, Section IV-A’s two audit passes without a second coder or adjudication.
- **Premise:** Authors auditing absence in their own prior publications need an independent reviewer, blinded coding, or at least reported disagreement checks to limit hindsight and confirmation bias.
- **Reproducible counterexample:** One coder treats a topology arrow plus configuration as a partial record; another treats it as a complete relation, or chooses different terms while knowing the desired “gap.” The PDF reports passes, not independent people, and provides no codebook agreement or preregistered questions.
- **Failure chain:** same authors + no independent coding/preregistration -> search and classification choices can reflect hindsight -> negative findings and contribution framing are not externally adjudicated -> evidentiary confidence is reduced. Add blinded independent coding and report agreement/disagreements.

### R7-F — The claimed contribution and roadmap value lack comparative validation (Major Revision)

- **Exact PDF locator:** page 2, contribution bullets; page 3, related-work statement that other systems establish the evidence forms; page 7, discussion; page 8, conclusion that the findings identify evidence needed to continue the roadmap.
- **Premise:** A decomposition presented as a research contribution should show that it detects meaningful errors or improves design decisions beyond an ordinary architecture review.
- **Reproducible counterexample:** Apply the proposed questions to a held-out integrated system and compare decisions with a baseline checklist or reviewer. The PDF presents no held-out result, accuracy/agreement measure, instrumentation derived from the schema, or roadmap decision changed by it.
- **Failure chain:** no external application/baseline -> incremental value unknown -> literature synthesis may be descriptive only -> roadmap implication is unsupported. Add a validated case or narrow the contribution to a position/requirements analysis.

### R7-G — The evidence corpus and source supplement cannot be resolved (Major Revision)

- **Exact PDF locator:** page 1 abstract’s source-evidence-supplement sentence; page 2 supplement title; page 4 Section IV-A’s 18 public-interface files and per-file SHA-256 statement.
- **Premise:** Corpus-based review claims require a persistent, directly resolvable manifest and evidence archive.
- **Reproducible counterexample:** Use the PDF alone to enumerate the 18 files, check one digest, or inspect an exact locator. No supplement URL, archive identifier, DOI, repository revision, or supplement-level hash is provided.
- **Failure chain:** archive unresolved -> focal audit cannot be replicated -> asymmetric comparator assertions cannot be independently repaired -> literature/evidence conclusions remain unverifiable. Embed decisive evidence and provide a persistent hashed archive citation.

### R7-H — The search protocol lacks a false-negative test (Major Revision)

- **Exact PDF locator:** page 4, Section IV-A term list, full-text/visual search, and two-pass negative check.
- **Premise:** Absence classification needs measured sensitivity to alternative terminology, figures, and indirect identity fields.
- **Reproducible counterexample:** Express a storage relation using only object IDs, CRUSH/PG notation, and owner references in a raster diagram. The described terms need not match, and the PDF specifies no OCR, exact query syntax, synonym expansion procedure, seeded positives, or recall result.
- **Failure chain:** untested recall -> record can be missed -> negative entry survives both author-controlled passes -> central claim may be false. Publish searches/traces and validate them with known positives and an independent reviewer.

### R7-I — The limitations omit the strongest threats to the review design (Major Revision)

- **Exact PDF locator:** page 4, Section IV-A scope limitations; page 7, final discussion paragraphs; page 8, conclusion.
- **Premise:** Limitations should disclose threats from outcome-conditioned literature selection, same-author coding, heterogeneous abstraction levels, and unresolved evidence artifacts—not only the distinction between public absence and implementation.
- **Reproducible counterexample:** List the threats demonstrated in R7-A–R7-E and search the discussion/conclusion for them. The paper acknowledges hidden telemetry and non-implementation inference but does not address search selection, reviewer dependence, grouped attribution, or comparator asymmetry.
- **Failure chain:** key design threats omitted -> readers cannot calibrate evidentiary strength -> bounded language appears more robust than the process warrants -> conclusions may be over-weighted. Add a structured threats-to-validity section.

### R7-J — Comparative shorthand and citation formatting obstruct verification (Minor Revision)

- **Exact PDF locator:** page 5, Table II’s “already established”/“novelty excluded” cells; pages 7–8, references, where some entries include direct URLs while others provide only conventional citation metadata.
- **Premise:** Broad comparative judgments need neutral wording, per-cell source locators, and consistent persistent identifiers.
- **Reproducible counterexample:** Attempt to verify “offload-location novelty excluded” for each DockerSSD/OffloadFS entry or “network-storage coordination already established” for each of three grouped systems. Table II gives no section/figure/page locators, and reference identifier detail is inconsistent.
- **Failure chain:** evaluative shorthand + coarse citation -> support is costly or impossible to locate -> attribution errors escape detection -> comparison readability and auditability decline. Split claims, use neutral evidence descriptions, and add exact locators/persistent IDs.
