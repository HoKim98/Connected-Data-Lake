# Round 02 — PDF-only reviewer B

- PDF SHA-256 verified: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`
- All eight PDF pages visually reread.

1. **Title — Minor Revision.** Locator: p. 1 title; p. 4, Section IV-B; p. 6, Section VI. Premise: the title should name the quantities actually manipulated and observed. Failure chain: the title promises “network transfer volume” separated from “storage placement,” but Section IV-B defines the new observation as application bytes at two scheduled connections, while Section VI states that Data Source selection performs neither placement, provisioning, nor migration. Readers can therefore infer an experiment that the paper expressly excludes. Minimal correction: retitle around “per-connection application bytes” and “fixed Data Source selection,” or introduce an actual placement intervention.
2. **Abstract — Minor Revision.** Locator: p. 1, Abstract. Premise: an abstract should expose the question, method, main result, and scope compactly. Failure chain: the abstract embeds predecessor architecture, cache policy, metric exclusions, fixed-copy details, scheduling, exact byte counts, four-condition behavior, and multiple caveats in one unusually dense paragraph. The decisive matched-pair claim is consequently buried among details repeated later in Sections I, IV, V, and VIII. Minimal correction: retain the two-factor design, the 6,966,888-byte matched result, the differing first-connection state, and one scope sentence; move implementation and predecessor details into the body.
3. **Core claim — Accept.**
4. **Contributions — Accept.**
5. **Experimental question — Accept.**
6. **Design — Accept.**
7. **Controls — Accept.**
8. **Decision rule — Accept.**
9. **Result evidence — Minor Revision.** Locator: p. 5, Section IV-C; p. 6, Table IV. Premise: evidence for an exact byte-count/digest decision must expose the exact observed values or provide a retrievable raw record. Failure chain: Table IV reports only `input`, `result`, and `pass`; Section IV-C gives the companion archive's hash but no URL, DOI, or other locator. A one-byte-short observation could therefore be concealed by the same semantic label, and a PDF reader cannot retrieve the endpoint records to audit it. Minimal correction: add a persistent artifact locator and publish exact per-endpoint counts and digest values or prefixes for each attempt.
10. **Related work — Accept.**
11. **Conclusion — Accept.**
12. **Figure 1 — Accept.**
13. **Table I — Accept.**
14. **Table II — Accept.**
15. **Table III — Accept.**
16. **Table IV — Minor Revision.** Locator: p. 6, Table IV. Premise: the table should display the exact measurements on which its pass/fail status depends. Reproducible counterexample: substitute a 6,966,887-byte receiver record for the expected 6,966,888-byte result. Section IV-B requires rejection, yet the published cell could still appear as `result` with `pass`, so the discrepancy is not independently visible. Minimal correction: replace `input` and `result` with exact sender/receiver byte counts and show the observed digest or a sufficient digest prefix in every connection row.
17. **Table V — Accept.**
18. **Format — Accept.**
19. **Readability — Minor Revision.** Locator: p. 1, Abstract and Section I; pp. 4–7, Sections IV–VIII; captions of Tables I–V. Premise: the central four-condition argument should be defined once and referenced consistently. Failure chain: fixed copies, two scheduled connection positions, non-additivity with the predecessor total, and absence of placement change are restated across pp. 1, 2, 5, 6, and 7 and again in long table captions. Repetition disperses the simple matched-pair hypothesis and makes readers repeatedly reconstruct the same scope boundary. Minimal correction: add one compact factors/hypotheses table, shorten captions to table-specific definitions, and consolidate recurring caveats into one limitations paragraph.
