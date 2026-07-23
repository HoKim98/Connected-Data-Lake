# Round 03 — PDF-only reviewer B

- SHA-256 before review: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`
- SHA-256 after review: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`

1. **Title — Minor Revision.** Locator: p. 1 title; p. 4, Section IV-B; p. 6, Section VI. Premise: a title should name the quantities actually manipulated and observed. Failure chain: the title promises separation of “network transfer volume” from “storage placement,” but Section IV-B defines the new metric as application bytes on two scheduled connections, and Section VI says the experiment performs neither placement, provisioning, nor migration. A reader can therefore expect an empirical placement comparison that the paper expressly excludes. Minimal correction: retitle around “per-connection application bytes” and “fixed Data Source selection,” or add an actual placement intervention.
2. **Abstract — Minor Revision.** Locator: p. 1, Abstract. Premise: the abstract should present the question, method, decisive result, and scope compactly. Failure chain: predecessor topology, page-cache policy, metric exclusions, fixed-copy behavior, scheduling, exact counts, four conditions, and several limitations appear in one dense paragraph. The decisive matched-pair observation is buried among details repeated in Sections I, IV, V, and VIII. Minimal correction: retain the two-factor design, matched 6,966,888-byte result, differing first-connection state, and one scope sentence; move implementation detail to the body.
3. **Core claim — Accept.**
4. **Contributions — Accept.**
5. **Experimental question — Accept.**
6. **Design — Accept.**
7. **Controls — Accept.**
8. **Decision rule — Accept.**
9. **Result evidence — Minor Revision.** Locator: p. 5, Section IV-C; p. 6, Table IV. Premise: an exact byte-count-and-digest decision requires exact observed values or a retrievable raw record. Failure chain: Table IV exposes only `input`, `result`, and `pass`; Section IV-C provides an archive hash but no URL, DOI, or other locator. A one-byte-short endpoint record could consequently be hidden behind the same semantic labels, while a PDF reader cannot retrieve the companion records to audit it. Minimal correction: add a persistent artifact locator and show exact counts plus digest values or sufficient prefixes for every endpoint and attempt.
10. **Related work — Accept.**
11. **Conclusion — Accept.**
12. **Figure 1 — Accept.**
13. **Table I — Accept.**
14. **Table II — Accept.**
15. **Table III — Accept.**
16. **Table IV — Minor Revision.** Locator: p. 6, Table IV. Premise: the table should display the exact measurements upon which `pass` depends. Reproducible counterexample: replace an expected 6,966,888-byte receiver observation with 6,966,887 bytes. Section IV-B requires rejection, but the visible row could still read `result` and `pass`; the numerical discrepancy cannot be independently detected from the table. Minimal correction: replace `input`/`result` aliases with exact sender and receiver counts and include the observed digest or a sufficient digest prefix in each row.
17. **Table V — Accept.**
18. **Format — Accept.**
19. **Readability — Minor Revision.** Locator: p. 1, Abstract and Section I; pp. 4–7, Sections IV–VIII; captions of Tables I–V. Premise: the four-condition argument should be defined once and referenced compactly. Failure chain: fixed copies, two connection positions, non-additivity with the predecessor total, and the absence of placement change recur across pp. 1, 2, 5, 6, and 7 and in long captions. This repetition disperses the matched-pair hypothesis and forces repeated reconstruction of the same scope boundary. Minimal correction: introduce one compact factor/hypothesis table, shorten captions to table-specific definitions, and consolidate recurring caveats into one limitations paragraph.
