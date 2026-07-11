# Round 04 — Reviewer A

Verified SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

All eight PDF pages were freshly rendered and inspected top-to-bottom in this round.

## 51 numbered statuses

| # | Semantic/presentation check | Status | Finding |
|---:|---|---|---|
| 1 | Hash verified | Accept | — |
| 2 | Page sequence complete | Accept | — |
| 3 | Title grammatically clear | Accept | — |
| 4 | Title consistent with conclusion | Accept | — |
| 5 | Author block complete | Accept | — |
| 6 | Abstract self-contained | Accept | — |
| 7 | Abstract focus | Minor Revision | S1 |
| 8 | Acronyms expanded | Accept | — |
| 9 | Introduction establishes distinction | Accept | — |
| 10 | “Reported” scope maintained | Accept | — |
| 11 | “Implemented” inference avoided | Accept | — |
| 12 | Two questions plainly worded | Accept | — |
| 13 | Co-reference language | Accept | — |
| 14 | Metric boundary language | Accept | — |
| 15 | Storage-set language | Accept | — |
| 16 | Contribution bullets parallel | Accept | — |
| 17 | Roadmap mapping justified | Minor Revision | S2 |
| 18 | Predecessor distinction | Accept | — |
| 19 | Figure 1 dashed/solid semantics | Accept | — |
| 20 | Figure 1 caption qualifications | Accept | — |
| 21 | Table I caption accuracy | Minor Revision | S3 |
| 22 | Table I column labels | Accept | — |
| 23 | Related-work organization | Accept | — |
| 24 | Related-work selection basis | Minor Revision | S4 |
| 25 | Source-record authority wording | Accept | — |
| 26 | Corpus count | Accept | — |
| 27 | Corpus manifest in PDF | Major Revision | S5 |
| 28 | Supplement retrieval path | Major Revision | S5 |
| 29 | Search vocabulary visibility | Accept | — |
| 30 | Search semantic completeness | Major Revision | S6 |
| 31 | Two-pass rationale | Accept | — |
| 32 | Independent adjudication | Minor Revision | S7 |
| 33 | Network relation definition | Accept | — |
| 34 | Storage relation definition | Accept | — |
| 35 | Topology/metric non-association rule | Accept | — |
| 36 | B1/B3 terminology | Accept | — |
| 37 | Result units | Accept | — |
| 38 | No invented path percentage | Accept | — |
| 39 | Published-environment purpose | Accept | — |
| 40 | Storage capacity notation | Minor Revision | S8 |
| 41 | Gateway/storage wording | Accept | — |
| 42 | Direct Node Access wording | Accept | — |
| 43 | “Decentralized Page Group” consistency | Accept | — |
| 44 | Table IV evidence-boundary wording | Accept | — |
| 45 | Table V identity wording | Accept | — |
| 46 | Discussion separates independent records | Accept | — |
| 47 | Discussion avoids causal overreach | Accept | — |
| 48 | Conclusion restates evidence gap | Accept | — |
| 49 | References correspond to citations | Accept | — |
| 50 | Visible layout integrity | Accept | — |
| 51 | Dense tables/captions | Minor Revision | S9 |

## 12-element matrix

| Element | Status | Finding |
|---|---|---|
| Title | Accept | — |
| Abstract | Minor Revision | S1 |
| Core claim | Major Revision | S5, S6 |
| Contributions | Minor Revision | S2 |
| Hypotheses/questions | Accept | — |
| Method/evidence design | Major Revision | S5–S7 |
| Controls/statistical judgment | Accept | — |
| Results | Major Revision | S5 |
| Related work | Minor Revision | S4 |
| Conclusion | Accept | — |
| Format | Accept | — |
| Readability | Minor Revision | S1, S9 |

## Non-Accept findings

- **S1 — Abstract lacks hierarchy.** Locator: PDF p.1 Abstract. **Premise:** a long abstract needs a clear progression from question to method to result. **Failure chain:** system lineage, experiment values, topology, relation predicates, artifact mechanics, findings, related work, and roadmap interpretation appear in one continuous block, so the central result competes with supporting qualifications.
- **S2 — “Continues” is not a testable roadmap relation.** Locator: PDF p.2 §I contribution bullet 3; p.3 Table I; p.7 §VII. **Premise:** a contribution framed as classification should define the relation being asserted. **Counterexample:** a missing metric boundary may motivate both Accelerated Data Transfer and an independent observability facility; the prose gives thematic similarity but no criterion that selects only “continuation.”
- **S3 — Table I’s caption misnames its contents.** Locator: PDF p.3 Table I caption and body. **Premise:** a table caption should accurately denote the entities in its rows. **Reproduction:** the caption says “endpoints,” while the rows summarize readiness, duration/resources/network volume, and a cross-paper comparison; those are records and measurements, not endpoints. The body’s corrected “Published record” heading makes the mismatch visible.
- **S4 — The related-work boundary is not independently reproducible.** Locator: PDF p.3 §III opening; p.5 Table II. **Premise:** a set called the closest evidence and used to delimit novelty needs a disclosed selection process. **Failure chain:** without a search date, query, venue/database scope, or rejected-candidate list, a reader cannot reproduce why one joint-placement/path system is included and another omitted.
- **S5 — The paper delegates its decisive evidence without a durable locator.** Locator: PDF p.1 Abstract; p.2 supplement paragraph; p.4 §IV.A corpus description; p.8 references. **Premise:** the PDF must uniquely identify evidence needed to verify its core negative claims. **Counterexample:** replacing one of the unnamed 18 files with a version that contains a co-referenced supplier field leaves every statement in this PDF unchanged but reverses the finding; no printed filename, hash, or artifact address exposes the substitution.
- **S6 — Listed nouns do not prove exhaustive semantic search.** Locator: PDF p.4 §IV.A opening paragraphs. **Premise:** negative source search requires documented handling of aliases and structured identifiers. **Counterexample:** `osd_set`, `primary`, `extent_map`, `netdev_stats`, or `out_octets` can express the sought records without the listed words; the PDF supplies no query expansion or false-negative calibration.
- **S7 — Interpretive reliability is not reported.** Locator: PDF p.4 §IV.A paragraph beginning “Two passes”; p.1 authors and p.8 references [4]–[5]. **Premise:** self-analysis of prior work should separate procedural repetition from independent judgment. **Failure chain:** the same assessor can apply the same mistaken relation interpretation in both passes; no independent coder, adjudicator, or sampled recheck is identified.
- **S8 — Capacity notation admits incompatible readings.** Locator: PDF p.6 Table III Storage row. **Premise:** technical notation should distinguish decimal TB from binary TiB when totals depend on the distinction. **Reproduction:** 24 × 5.8 TB is 139.2 TB, but 24 × 5.8 TiB is approximately 153 TB decimal; the printed 154-TB total is compatible only with the latter interpretation while the row prints TB for the drives.
- **S9 — Table typography is too compressed for verification.** Locator: PDF p.5 Table II; p.6 Table III; p.7 Tables IV–V. **Premise:** evidence synthesis should support fast row and column comparison. **Reproduction:** small multi-line cells and long all-capital captions make it difficult to preserve the current row while moving between record, observation, placement, and boundary columns at full-page scale.
