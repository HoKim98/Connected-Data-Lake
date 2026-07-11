# Round 07 — Reviewer A

Verified SHA-256: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`

All eight PDF pages were freshly rendered and inspected top-to-bottom in this round.

## 51 numbered statuses

| # | Visual/internal-consistency check | Status | Finding |
|---:|---|---|---|
| 1 | Hash | Accept | — |
| 2 | Eight pages in order | Accept | — |
| 3 | Title rendering | Accept | — |
| 4 | Author rendering | Accept | — |
| 5 | Abstract visual balance | Minor Revision | V1 |
| 6 | Abstract terms defined | Accept | — |
| 7 | Funding-note copy quality | Minor Revision | V2 |
| 8 | Introduction reading flow | Accept | — |
| 9 | Section hierarchy | Accept | — |
| 10 | Binary questions visible | Accept | — |
| 11 | Co-referenced falsifier | Accept | — |
| 12 | Contribution bullets | Accept | — |
| 13 | Lineage subsection balance | Accept | — |
| 14 | Figure 1 boxes legible | Accept | — |
| 15 | Figure 1 solid/dashed legend | Accept | — |
| 16 | Figure 1 metric-label placement | Minor Revision | V3 |
| 17 | Figure 1 caption scope | Accept | — |
| 18 | Table I column labels | Accept | — |
| 19 | Table I caption/body consistency | Minor Revision | V4 |
| 20 | Related-work headings | Accept | — |
| 21 | Table II row alignment | Accept | — |
| 22 | Table II caption density | Minor Revision | V5 |
| 23 | Analysis-boundary heading | Accept | — |
| 24 | Source corpus statement | Accept | — |
| 25 | Corpus artifact locator | Major Revision | V6 |
| 26 | Search recall support | Major Revision | V7 |
| 27 | Metric-boundary sentence | Accept | — |
| 28 | Network/storage comparison symmetry | Accept | — |
| 29 | Table III column alignment | Accept | — |
| 30 | Table III capacity consistency | Minor Revision | V8 |
| 31 | Table III text size | Minor Revision | V5 |
| 32 | Storage-placement subsections | Accept | — |
| 33 | Exact roadmap term | Accept | — |
| 34 | Table IV column headings | Accept | — |
| 35 | Table IV denominator clarity | Minor Revision | V9 |
| 36 | Table IV boundary statements | Accept | — |
| 37 | Table V column headings | Accept | — |
| 38 | Table V missing-record row | Accept | — |
| 39 | Client/storage logical split | Accept | — |
| 40 | Placement/traffic independence | Accept | — |
| 41 | Discussion paragraph order | Accept | — |
| 42 | Discussion qualifiers | Accept | — |
| 43 | Conclusion legibility | Accept | — |
| 44 | Conclusion matches tables | Accept | — |
| 45 | Reference-column balance | Accept | — |
| 46 | Reference text legibility | Accept | — |
| 47 | No clipping/overlap | Accept | — |
| 48 | No broken figure/table continuation | Accept | — |
| 49 | Terminology consistency | Accept | — |
| 50 | Format | Minor Revision | V2–V5 |
| 51 | Readability | Minor Revision | V1, V5 |

## 12-element matrix

| Element | Status | Finding |
|---|---|---|
| Title | Accept | — |
| Abstract | Minor Revision | V1 |
| Core claim | Major Revision | V6, V7 |
| Contributions | Accept | — |
| Hypotheses/questions | Accept | — |
| Method/evidence design | Major Revision | V6, V7 |
| Controls/statistical judgment | Minor Revision | V8 |
| Results | Major Revision | V6 |
| Related work | Accept | — |
| Conclusion | Accept | — |
| Format | Minor Revision | V2–V5 |
| Readability | Minor Revision | V1, V5 |

## Non-Accept findings

- **V1 — Abstract creates a visually dominant text wall.** Locator: PDF p.1 Abstract. **Premise:** first-page hierarchy should let readers separate inherited result, new method, and new finding. **Failure chain:** a long bold block fills almost the complete left column and continues at the top of the right, so individual claims have no visual hierarchy and the introduction begins mid-page beside the abstract continuation.
- **V2 — Funding note contains visible spacing defects.** Locator: PDF p.1 bottom-left funding note. **Premise:** final submission typography should preserve word boundaries around parenthetical expansions. **Reproduction:** strings such as `IITP(Institute`, `government(Ministry`, and `Resources(MOTIR` visibly omit spaces, producing avoidable copy-editing noise.
- **V3 — Figure 1 spatially associates an explicitly unbounded metric.** Locator: PDF p.3 Figure 1, label “Group B total; boundary unstated” above the gateway–client region; compare p.4 §IV.A metric-boundary sentence. **Premise:** figure proximity should not imply a relation the text says is unreported. **Failure chain:** readers can naturally attach the nearby total to the client–server arrow even though the declared rule says a logical arrow does not associate that quantity with endpoints; an unanchored note or explicit “not tied to either arrow” marker would avoid the inference.
- **V4 — Table I caption still says endpoints while the table contains records.** Locator: PDF p.3 Table I caption and “Published record” column. **Premise:** captions should describe the table’s semantic unit. **Reproduction:** readiness, duration, resources, network volume, and a cross-paper comparison are not endpoints; the body’s record-oriented heading conflicts with the endpoint-oriented caption.
- **V5 — Captions and tables are overcompressed.** Locator: PDF p.5 Table II; p.6 Table III. **Premise:** tables central to evidence synthesis should be scannable at full-page view. **Reproduction:** four-to-five-line capitalized captions and small wrapped cells make row tracking and label decoding substantially harder than the body text.
- **V6 — Core evidence is visually and bibliographically absent from the PDF.** Locator: PDF p.2 final §I paragraph; p.4 §IV.A corpus description; p.8 references. **Premise:** a corpus-wide negative claim needs a visible persistent locator to its manifest and audit. **Failure chain:** the supplement is named but has no URL, artifact identifier, reference entry, filenames, or printed hashes, so a reader cannot determine which 18 files produced the tables.
- **V7 — Search completeness is asserted without a visible recall check.** Locator: PDF p.4 §IV.A paragraphs listing terms and passes. **Premise:** negative retrieval should show how aliases outside the displayed word list were handled. **Counterexample:** `octets`, `acting`, `primary`, or `pg_map` can encode the sought values without matching “volume, replica, device, counter, interface, link, path”; the rendered method contains no synonym or seed test.
- **V8 — Table III capacity figures do not share an explicit unit basis.** Locator: PDF p.6 Table III Storage row. **Premise:** internally tabulated quantities must arithmetically cohere. **Reproduction:** 4 × 6 × 5.8 TB = 139.2 TB, while the same row states 154 TB; treating 5.8 as TiB nearly reconciles the values, but the printed unit is TB.
- **V9 — Table IV leaves “500” grammatically unbound.** Locator: PDF p.7 Table IV, first two “Published record” cells. **Premise:** a table value should state its denominator/entity without requiring prose lookup. **Failure chain:** “about 110 s for 500” and “about 67 s for 500” do not identify 500 allocations, bindings, datasets, or configurations inside the cells; different readers can assign different units.
