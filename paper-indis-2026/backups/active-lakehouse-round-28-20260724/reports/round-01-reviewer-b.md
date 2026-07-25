# Round 01 — PDF-only reviewer B

- PDF SHA-256 verified: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`
- All eight pages visually reviewed; no material other than the immutable PDF was used.

1. **Title — Minor Revision.** Location: p. 1, title; compare p. 4, Section IV-B and p. 6, Section VI. Premise: the title should identify the actual intervention and metric. Failure chain: it promises “network transfer volume” versus “storage placement,” while Section IV-B measures application bytes at two scheduled connections and Section VI states that no placement, provisioning, or migration occurs. Thus a reader can reasonably expect an experiment the paper expressly does not perform. Minimal correction: name “per-connection application bytes” and “fixed Data Source selection,” or add a genuine placement intervention.
2. **Abstract — Accept.**
3. **Core claim — Accept.**
4. **Contributions — Accept.**
5. **Experimental question — Accept.**
6. **Design — Accept.**
7. **Controls — Accept.**
8. **Decision rule — Accept.**
9. **Result evidence — Minor Revision.** Location: p. 5, Section IV-C; p. 6, Table IV. Premise: exact endpoint identity is the decision criterion, so the observed exact values must be independently inspectable. Failure chain: Table IV displays only `input`, `result`, and `pass`; Section IV-C gives an archive hash but no persistent locator. From the PDF, a 6,966,887-byte observation could be hidden behind the same `result; pass` labels, and the raw record cannot be retrieved for checking. Minimal correction: add an artifact URL/DOI and report exact counts and digest values or prefixes per endpoint and attempt.
10. **Related work — Accept.**
11. **Conclusion — Accept.**
12. **Figure 1 — Accept.**
13. **Table I — Accept.**
14. **Table II — Accept.**
15. **Table III — Accept.**
16. **Table IV — Minor Revision.** Location: p. 6, Table IV. Premise: semantic aliases must not replace the exact measurements on which acceptance depends. Reproducible counterexample: change one expected 6,966,888-byte receiver record to 6,966,887 bytes; Section IV-B requires rejection, but the published cell could still appear as `result; pass`, leaving the discrepancy invisible. Minimal correction: print exact sender/receiver byte counts and the observed digest or digest prefix in every row.
17. **Table V — Accept.**
18. **Format — Accept.**
19. **Readability — Minor Revision.** Location: p. 1, Abstract and Section I; pp. 4–7, Sections IV–VIII; Tables I–V captions. Premise: the four-condition argument should be introduced once and referenced compactly. Failure chain: the same caveats—one predecessor total, two scheduled connection positions, non-additivity, fixed copies, and no placement change—recur on pp. 1, 2, 5, 6, and 7 and in long captions, dispersing the simple matched-pair hypothesis and result. Minimal correction: add one compact variables/hypotheses table, shorten captions to table-specific definitions, and consolidate repeated caveats into one limitations paragraph.
