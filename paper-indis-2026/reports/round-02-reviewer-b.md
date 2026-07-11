# Reviewer B — Hostile Review Round 02

Verified SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

The PDF was reopened, freshly rendered, and inspected from page 1 through page 8 for this round. PDF page indices are used as locators. No overall verdict or score is assigned.

## 51 numbered statuses

| # | Review milestone | Status | Basis |
|---:|---|---|---|
| 1 | Hash identity | Accept | — |
| 2 | Page completeness | Accept | — |
| 3 | Title accuracy | Accept | — |
| 4 | Abstract motivation | Accept | — |
| 5 | Abstract scope disclosure | Accept | — |
| 6 | Abstract readability | Minor Revision | R2-I |
| 7 | Problem importance | Accept | — |
| 8 | Separation of traffic and placement concepts | Accept | — |
| 9 | Terminology | Accept | — |
| 10 | Research lineage | Accept | — |
| 11 | Binary network question | Accept | — |
| 12 | Binary storage question | Accept | — |
| 13 | Falsifier specificity | Accept | — |
| 14 | Network completeness rule | Accept | — |
| 15 | Storage completeness rule | Minor Revision | R2-B |
| 16 | Metric-boundary semantics | Accept | — |
| 17 | Contribution clarity | Accept | — |
| 18 | Nontriviality of storage finding | Major Revision | R2-A |
| 19 | Generality of contribution | Major Revision | R2-A, R2-D |
| 20 | Claim restraint | Accept | — |
| 21 | Source-version statement | Accept | — |
| 22 | Publication locators | Accept | — |
| 23 | Interface-corpus inspectability | Major Revision | R2-C |
| 24 | Supplement linkage | Major Revision | R2-C |
| 25 | Search mechanics | Major Revision | R2-D |
| 26 | Search recall | Major Revision | R2-D |
| 27 | Record-join mechanics | Major Revision | R2-B, R2-D |
| 28 | Negative-result audit trail | Major Revision | R2-C, R2-D |
| 29 | Independent classification | Major Revision | R2-D |
| 30 | Method sensitivity analysis | Major Revision | R2-D |
| 31 | Related-work selection | Minor Revision | R2-G |
| 32 | Related-work topical breadth | Accept | — |
| 33 | Related-work taxonomy | Accept | — |
| 34 | “Closest” evidence label | Minor Revision | R2-G |
| 35 | Figure 1 topology | Accept | — |
| 36 | Figure 1 caveat | Accept | — |
| 37 | Table I synthesis | Accept | — |
| 38 | Table II comparator provenance | Minor Revision | R2-G |
| 39 | Table III arithmetic consistency | Minor Revision | R2-E |
| 40 | Table III environment coverage | Accept | — |
| 41 | Table IV boundary reporting | Accept | — |
| 42 | Table IV uncertainty | Minor Revision | R2-F |
| 43 | Table V claim support | Major Revision | R2-C, R2-D |
| 44 | Percentage computation | Accept | — |
| 45 | Use of inherited statistics | Minor Revision | R2-F |
| 46 | Avoidance of invented measurements | Accept | — |
| 47 | Treatment of cache/routing alternatives | Accept | — |
| 48 | Discussion of methodological threats | Major Revision | R2-D |
| 49 | Conclusion support | Major Revision | R2-A, R2-C |
| 50 | Visible layout | Accept | — |
| 51 | Dense-table readability | Minor Revision | R2-I |

## Non-Accept findings

- **R2-A — The storage-gap result is close to being entailed by the setup.** Locator: p.2 §I, paragraphs beginning “This paper differs” and “The paper asks”; p.5 §IV-C, first paragraph; p.8 §VIII. **Premise:** a research result should resolve an uncertainty not already fixed by an acknowledged premise. **Failure chain:** the paper establishes that the two studies have no shared dataset, binding, invocation, or operational instance, and then asks whether their records contain one same-invocation binding-to-supplier relation. Without a shared operational key, that negative is expected by construction; the paper does not demonstrate an alternative integration path whose failure makes the observation consequential.

- **R2-B — The storage predicate excludes plausible equivalent evidence.** Locator: p.2 §I, second binary question; p.4 §IV-A, complete-storage definition; p.5 §IV-C, “four followed elements.” **Premise:** a completeness rule should be representation-independent or justify why named schema objects are indispensable. **Counterexample:** a trace co-referencing invocation ID, immutable dataset hash, execution host, requested extents, and Ceph acting set can establish the supplier relation even if `ModelStorageBinding` is resolved in a separate immutable catalog rather than copied into the invocation record. The paper does not state whether such a lossless join passes its rule.

- **R2-C — The decisive source evidence is externalized without a usable locator in the PDF.** Locator: p.1 Abstract; p.2 §I, supplement paragraph; p.4 §IV-A, 18-file corpus paragraph; p.7 Table V. **Premise:** a negative evidence table must expose the audited items or a stable route to them. **Failure chain:** Table V’s last row asserts absence across an invocation, while filenames, hashes, fields, and negative-entry locators are said to be in a supplement that has no visible citation or retrieval identifier; the central row therefore cannot be checked from the paper artifact.

- **R2-D — The documentary protocol has no demonstrated false-negative control.** Locator: p.4 §IV-A, search-term paragraph and two-pass paragraph; p.7 §VII, final paragraph. **Premise:** manual full-text searching and identity tracing require query specification, a coding protocol, and sensitivity or agreement evidence. **Counterexample/failure chain:** fields named `acting_set`, `pgid`, `primary`, and `rx_bytes` need not match the printed vocabulary; a reviewer may also classify a diagram arrow differently. No seeded record, schema enumeration, second coder, or alternative-query run shows that either failure mode is caught.

- **R2-E — Table III’s printed capacity units do not arithmetically reconcile.** Locator: p.6 Table III, “Storage” row and caption definitions. **Premise:** quantities in a reproduced configuration should be internally consistent under the paper’s own units. **Counterexample:** four nodes × six drives × 5.8 TB equals 139.2 TB, not the printed 154-TB cluster capacity. A TiB/decimal conversion could explain a source value, but the row labels the drives in TB and the caption explicitly distinguishes TB from TiB; the basis needs clarification.

- **R2-F — The inherited confidence intervals are not connected to the inherited volume result.** Locator: p.5 §IV-D and §V-A; p.6 Table III “Workload and controls”; p.7 Table IV. **Premise:** citing 100 trials and 95% intervals should identify which reported variable has an interval. **Failure chain:** Table IV gives only fixed point volumes and §IV-D says no unreported interval is added, leaving it unclear whether the confidence intervals concern duration, CPU, memory, transfer volume, or all of them.

- **R2-G — Related-system selection cannot substantiate “closest.”** Locator: p.3 §III opening; p.5 Table II caption and rows. **Premise:** a superlative comparison requires a reproducible candidate universe. **Counterexample:** a data-lineage system outside the hand-selected storage-function categories could expose a more direct invocation-to-physical-holder record; the PDF gives no search strategy or exclusion ledger with which to reject it.

- **R2-I — Presentation density obscures the argument hierarchy.** Locator: p.1 Abstract; p.5 Table II; p.6 Table III; p.7 Table IV. **Premise:** the reader should be able to distinguish inherited facts, new classification rules, and new findings quickly. **Failure chain:** the long bold abstract and highly compressed tables interleave all three, while lengthy all-capital captions consume substantial visual attention; the content remains readable but is harder to audit than necessary.

## 12-element matrix

| Element | Status | Basis |
|---|---|---|
| Title | Accept | — |
| Abstract | Minor Revision | R2-I |
| Core claim | Major Revision | R2-A–R2-D |
| Contributions | Major Revision | R2-A, R2-D |
| Hypotheses/questions | Minor Revision | R2-B |
| Method/evidence design | Major Revision | R2-C, R2-D |
| Controls/statistical judgment | Major Revision | R2-D, R2-F |
| Results | Major Revision | R2-A, R2-C |
| Related work | Minor Revision | R2-G |
| Conclusion | Major Revision | R2-A, R2-C |
| Format | Accept | — |
| Readability | Minor Revision | R2-I |
