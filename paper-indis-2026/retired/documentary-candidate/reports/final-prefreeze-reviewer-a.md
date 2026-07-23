# Final Pre-freeze PDF-only Review A

PDF SHA-256 verified: `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9`.

All eight rendered pages were inspected in order. The reviewer confirmed the co-referenced falsifier on PDF p. 2, the explicit metric-boundary rule on p. 4, the exact `Decentralized Page Group` term on p. 6, and the absence of a DOI claim.

## 51-item matrix

| # | Status | # | Status | # | Status |
|---:|---|---:|---|---:|---|
| 1 | Accept | 18 | Accept | 35 | Accept |
| 2 | Accept | 19 | Accept | 36 | Accept |
| 3 | Accept | 20 | Accept | 37 | Accept |
| 4 | Minor Revision (F1) | 21 | Minor Revision (F3) | 38 | Minor Revision (F7) |
| 5 | Accept | 22 | Accept | 39 | Minor Revision (F8) |
| 6 | Accept | 23 | Accept | 40 | Accept |
| 7 | Minor Revision (F2) | 24 | Major Revision (F4) | 41 | Accept |
| 8 | Accept | 25 | Major Revision (F4) | 42 | Accept |
| 9 | Accept | 26 | Accept | 43 | Accept |
| 10 | Accept | 27 | Accept | 44 | Minor Revision (F9) |
| 11 | Accept | 28 | Major Revision (F5) | 45 | Accept |
| 12 | Accept | 29 | Minor Revision (F6) | 46 | Accept |
| 13 | Accept | 30 | Accept | 47 | Minor Revision (F10) |
| 14 | Accept | 31 | Accept | 48 | Minor Revision (F11) |
| 15 | Accept | 32 | Accept | 49 | Accept |
| 16 | Accept | 33 | Accept | 50 | Accept |
| 17 | Accept | 34 | Major Revision (F4, F5) | 51 | Minor Revision (F2, F11) |

## Element matrix

| Element | Status |
|---|---|
| Title | Minor Revision (F1) |
| Abstract | Minor Revision (F2) |
| Core claim | Major Revision (F4, F5) |
| Contributions | Minor Revision (F3) |
| Hypotheses/questions | Accept |
| Method/evidence design | Major Revision (F4--F6) |
| Controls/statistical judgment | Minor Revision (F7) |
| Results | Major Revision (F4) |
| Related work | Minor Revision (F10) |
| Conclusion | Accept |
| Format | Minor Revision (F11) |
| Readability | Minor Revision (F2, F11) |

## Non-Accept findings

### F1 — Study type

Locator: p. 1 title; p. 2 Section I. Premise: the title should distinguish an operational system evaluation from a publication-record comparison. The title can also describe an implementation paper, while Section I disclaims a new controller, runtime, storage function, and benchmark.

### F2 — Abstract density

Locator: p. 1 Abstract. Premise: an abstract should be concise. The reviewer reported a 384-word count and found the one-paragraph abstract dense.

### F3 — Roadmap classification

Locator: p. 2 Section I contribution 3; p. 3 Table I; p. 6 Section VI-C; p. 7 Section VII. Premise: categorical contributions should exclude alternative categories. The reviewer says observability or provenance could instead name the two gaps.

### F4 — Supplement retrievability

Locator: p. 1 Abstract; p. 2 end of Section I; p. 4 Section IV-A; p. 8 References. Premise: a negative-evidence corpus must be uniquely identifiable. The PDF names an 18-file corpus and a titled accompanying supplement but does not print its file inventory, digests, URL, or reference entry.

### F5 — Search recall

Locator: p. 4 Section IV-A. Premise: negative search should document synonym coverage or recall calibration. The reviewer proposes `tx_bytes`, `rx_bytes`, octets, ingress/egress, CRUSH acting set, placement group, and OSD mapping as possible unmatched labels.

### F6 — Independent coding

Locator: p. 4 Section IV-A; p. 1 authors; p. 8 References 4--5. Premise: a self-audit should report independent coders or adjudication. The two evidence passes may repeat one interpretation error.

### F7 — Uncertainty

Locator: p. 5 Sections IV-D and V-A; p. 6 Table III. Premise: invoked confidence intervals should be printed or declared unavailable. The PDF gives inherited point values and states that no unreported interval or variance is added.

### F8 — Published storage capacities

Locator: p. 6 Table III. Premise: hardware capacities should be arithmetically consistent. Four nodes times six reported 5.8-TB drives gives 139.2 TB rather than the separately published 154-TB cluster figure.

### F9 — Hypothetical aggregate

Locator: p. 5 Section V-B; p. 7 Section VII. Premise: the paper should illustrate how the unreported path could change an aggregate. The reviewer assigns an invented 29.61-GiB storage path to both conditions and derives approximately 49.99 percent.

### F10 — Related-work selection

Locator: p. 3 Section III opening; p. 5 Table II. Premise: `closest` evidence should have a candidate pool, search date/query, and exclusion log beyond the printed inclusion/exclusion rule.

### F11 — Table density

Locator: pp. 5--7 Tables II--V. Premise: tables should be readable at normal view. The reviewer found the complete term-defining captions and small table text dense.
