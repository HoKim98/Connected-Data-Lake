# Final review attempt 009 — PDF-only reviewer A (verbatim)

- Frozen input: SHA-256 `df665476f955054efe5c7b728248ccb7490cf13ce6bbc237318e7de0ac1a954f`
- Input available to reviewer: the frozen PDF only, with the neutral rubric and output-discipline instruction.

PDF read: pages 1-8

Milestone labels: all 114 applicable milestones `Accept`.

Element labels: all 24 elements `Accept` except Format `Minor Revision`.

Verification notes (overall): I cross-checked all printed numbers: 1 − 26.3 KiB/4.547 GiB = 99.99945% → "99.999%" (consistent, not overstated); 1 − 19.113/59.491 = 67.87% → "67.9%"; 59.491 − 19.113 = 40.378 s matches Table V; CI midpoints all match their means; 6 pairs → 2⁶ = 64 sign assignments, one-sided p = 1/64 = 0.0156 < 0.025 as the pre-stated rule requires; 12 records = 6 cycles × 2 paths with 3-and-3 counterbalanced ordering; mean pull bandwidth ≈ 0.66 Gbit/s, confirming "below one percent of the 100 Gbit/s link rate"; figure peak (~10.4 Gbit/s) matches "exceeds 10 gigabits per second"; abstract ≈ 278 words, one paragraph; abstract, Fig. 1 caption, Sections V–VIII, and Table V agree on every number; Q6 parameters match the printed workload description; all 46 references are cited in text; captions of Fig. 1 and Tables I–V each redefine Ops/Dev/eDMA/Wasm/compute-pulls-data as used; Tables II–V span the full page width and Table I its full column width; the contribution is explicitly declared "foundational"; no limitations section, no reading-guide, no first-person, no release link, no driver/firmware identifiers, no code or command detail; predecessor distinction is confined to the Table II taxonomy with attributed background elsewhere.

## Non-Accept findings

1. **Element: Format — Minor Revision.** (1) Location: page 2, Section II-B, third paragraph: "reports a 99.978 percent reduction in transferred traffic. The same path completes the end-to-end pipeline 45.5 percent faster than client-side filtering [6]." versus page 6, Section V: "The paired traffic reduction is 99.999%, ... The paired elapsed-time reduction is 67.9%," and page 1 abstract "99.999% ... 67.9%", page 5 "95%". (2) Requirement violated: uniform document-wide notation for the same quantity class (percentages attached to decimal numerals). (3) Failure chain: (a) page 2 prints two precise percentage statistics as numeral + spelled-out "percent"; (b) pages 1, 5, 6, 7 print the same class of statistic as numeral + "%"; (c) identical constructions appear in two different notations within one document — a reproducible formatting inconsistency.

Process-tagged labels certify only that the PDF itself exhibits no visible violation; they do not certify external process compliance.

Label counts: Accept: 137 (114 milestones, 23 elements); Minor Revision: 1; Major Revision: 0; Reject: 0.
