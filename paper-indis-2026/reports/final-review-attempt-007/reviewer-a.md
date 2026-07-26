# Final review attempt 007 — PDF-only reviewer A (verbatim)

- Frozen input: SHA-256 `df665476f955054efe5c7b728248ccb7490cf13ce6bbc237318e7de0ac1a954f`
- Input available to reviewer: the frozen PDF only, with the neutral rubric and output-discipline instruction.

PDF read: pages 1-8

Overall verification notes: I cross-checked all printed numbers. Traffic reduction 1 − 26.3 KiB/4.547 GiB = 99.99945% → 99.999% (consistent in abstract, Sec. V, VI, VII, VIII, Fig. 1 caption, Table V); elapsed reduction 1 − 19.113/59.491 = 67.87% → 67.9%; paired difference 59.491 − 19.113 = 40.378 s; CI midpoints (58.516+60.466)/2 = 59.491, (18.908+19.318)/2 = 19.113, (39.266+41.490)/2 = 40.378 all symmetric; 2^6 = 64 sign assignments, 1/64 = 0.0156 < 0.025 threshold; mean pull bandwidth 4.547 GiB/59.491 s ≈ 0.66 Gbit/s < 1% of 100 Gbit/s as claimed; inset burst ~2 Mbit/s × 0.1 s ≈ 25 KiB coheres with the 26.3 KiB total; abstract ≈ 286 words in one paragraph; 8 sections, 1 figure, 5 tables, 8 pages; all coined terms are defined at first use and redefined in every caption; all five tables span their declared widths.

Milestone labels: all 114 applicable milestones `Accept`.

Element labels: all 24 elements `Accept` except format `Minor Revision` and citations `Minor Revision`.

## Non-Accept findings

1. **Element: format** — (1) Location: page 2, Section II-B, "reports a 99.978 percent reduction in transferred traffic. The same path completes the end-to-end pipeline 45.5 percent faster than client-side filtering [6]" versus page 6, Section V, "The paired traffic reduction is 99.999%" (and "%" throughout Sections V–VIII, Fig. 1 area, and Table V). (2) Requirement violated: uniform venue-style number notation; IEEE-style prose uses the "%" symbol with numerals, and one document must apply a single convention to the same construct. (3) Failure chain: the reader meets numeral+"percent" spelled out twice on page 2, then numeral+"%" for every other percentage in the paper; no printed rule distinguishes the two forms, so identical quantities are typeset two different ways in one manuscript; fix is a copyedit of the two page-2 instances.

2. **Element: citations** — (1) Location: page 7, References [1]–[4]: [1] "Apache iceberg table specification", [2] "Apache parquet format specification", [3] "Apache arrow DataFusion: A fast, embeddable, modular analytic query engine", [4] "Iceberg rust: Datafusion integration". (2) Requirement violated: reference titles must preserve proper-noun capitalization under sentence-casing (Iceberg, Parquet, Arrow, Rust, DataFusion are proper product names). (3) Failure chain: entry [3] preserves "DataFusion" but lowercases "arrow" within the same title, proving the lowercasing is an uncorrected sentence-casing artifact rather than a style choice; entry [4] prints "Datafusion" while the body and entry [3] print "DataFusion", an inconsistent rendering of one name inside one document; [1] "iceberg" and [2] "parquet" contradict the capitalized body forms; fix is protecting capitalization in the four bibliography entries.

Process-tagged labels certify only that the PDF itself exhibits no visible violation; they do not certify external process compliance.

Label counts: Accept 136, Minor Revision 2, Major Revision 0, Reject 0.
