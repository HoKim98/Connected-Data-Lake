# Final review attempt 004 — PDF-only reviewer A (verbatim)

- Frozen input: SHA-256 `df665476f955054efe5c7b728248ccb7490cf13ce6bbc237318e7de0ac1a954f`
- Input available to reviewer: the frozen PDF only, with the neutral rubric and output-discipline instruction.

PDF read: pages 1-8

Milestone labels: all 114 applicable milestones `Accept`.

Element labels: all 24 elements `Accept` except format `Minor Revision` and citations `Minor Revision`.

## Non-Accept findings

1. **Element: citations — Minor Revision.** (1) Page 8, reference [28]: "H. Kim and J. Kim, 'ePipe: Decomposing the WebAssembly streaming I/O tax into data-path and guest-computation costs,' 2026, manuscript." — cited twice on page 3 (Related Work: "ePipe decomposes Wasm streaming input/output [26]–[28]" and "ePipe separates the WebAssembly streaming input/output path from guest computation [28], [31]"). (2) Requirement violated: cited sources must permit a reader to verify the attributed claims; every other online/preprint entry in the bibliography carries a venue, arXiv identifier, or URL, but [28] carries none. (3) Failure chain: (a) the body attributes a specific technical decomposition to ePipe; (b) [28] gives no venue, DOI, URL, or archive identifier — only "2026, manuscript"; (c) a reader has no retrieval path; (d) the ePipe-specific related-work characterization is therefore unverifiable from the printed record, unlike the co-cited [31], which covers only the Roadrunner data-hose claim. Fix: supply an accessible identifier or drop the standalone reliance on [28].

2. **Element: format — Minor Revision.** (1) Page 2, Section II.B: "reports a 99.978 percent reduction in transferred traffic. The same path completes the end-to-end pipeline 45.5 percent faster" versus page 1 abstract and pages 6–7 (Sections V–VII, Table V): "99.999%", "67.9%", "95%". (2) Requirement violated: unit notation must be internally consistent; the same unit (percentage attached to a numeral) is rendered as spelled-out "percent" in Section II.B but as the "%" symbol everywhere else. (3) Failure chain: compare "99.978 percent" (p. 2) with "99.999%" (p. 1 and p. 6) — identical construction (decimal numeral + percentage unit), two typographic forms in the same document; a copyedit pass must normalize one form. ("one percent" on p. 7 with a spelled number is idiomatic and not part of this defect.)

Verification notes: arithmetic and cross-references were checked and hold — 59.491 − 19.113 = 40.378 s; 1 − 19.113/59.491 = 67.87% ≈ 67.9%; 26.3 KiB / 4.547 GiB = 5.5×10⁻⁶, giving 99.99945% ≈ 99.999%; 2⁶ = 64 sign assignments, 1/64 = 0.0156 < 0.025; all Table V interval midpoints equal their printed means; mean pull bandwidth 4.547 GiB / 59.491 s ≈ 0.66 Gbit/s, confirming the "below one percent of 100 Gbit/s" statement; figure caption numbers, abstract, Sections V–VII, and Table V agree; abstract is one paragraph of ≈293 words in the required order; sections number eight, tables five, figure one; the scalar 12,330,426,888.4637 is consistent at both mentions and plausible for TPC-H Q6 at SF 100 with the standard 1994/0.05–0.07/24 parameters.

Process-tagged labels ([process] milestones) reflect only the absence of visible violations in the PDF itself and do not certify external process compliance.

Label counts: Accept = 136; Minor Revision = 2; Major Revision = 0; Reject = 0.
