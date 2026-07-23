# Round 05 — PDF-only reviewer B

- SHA-256 before review: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`
- SHA-256 after review: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`

1. **Title — Minor Revision.** Locator: p. 1 title; p. 4, Section IV-B; p. 6, Section VI; p. 7, Section VIII. Premise: the title should identify what the experiment manipulates and measures. Failure chain: the title promises separation of “network transfer volume” from “storage placement,” but Section IV-B measures application bytes on two scheduled connections, while Sections VI and VIII state that no placement, provisioning, or migration occurs and that the predecessor's transfer-volume metric is not decomposed. A reader can therefore expect a placement experiment that the paper expressly excludes. Minimal correction: retitle around “per-connection application bytes” and “fixed Data Source selection,” or add an actual placement intervention.
2. **Abstract — Minor Revision.** Locator: p. 1, Abstract. Premise: an abstract should present the question, method, decisive result, and scope compactly. Failure chain: predecessor topology, page-cache policy, metric exclusions, fixed-copy details, scheduling, exact byte counts, four-condition outcomes, and multiple caveats are combined into one dense paragraph. The matched-pair result is consequently buried among details repeated in Sections I, IV, V, and VIII. Minimal correction: retain the two-factor design, identical 6,966,888-byte result, differing first-connection state, and one scope sentence; move implementation detail into the body.
3. **Core claim — Accept.**
4. **Contributions — Accept.**
5. **Experimental question — Accept.**
6. **Design — Accept.**
7. **Controls — Accept.**
8. **Decision rule — Accept.**
9. **Result evidence — Minor Revision.** Locator: p. 5, Section IV-C, “Physical Environment.” Premise: the claimed complete companion record must be discoverable for independent replay. Failure chain: Section IV-C provides the archive name and SHA-256 digest but no URL, DOI, repository identifier, or retrieval instruction. A digest can authenticate bytes already obtained but cannot locate them. A reader with the PDF cannot retrieve the executable, schedule, endpoint records, or checksums needed to reproduce the four attempts. Minimal correction: add a persistent artifact URL or DOI bound to the stated archive digest.
10. **Related work — Accept.**
11. **Conclusion — Accept.**
12. **Figure 1 — Accept.**
13. **Table I — Accept.**
14. **Table II — Accept.**
15. **Table III — Accept.**
16. **Table IV — Accept.**
17. **Table V — Accept.**
18. **Format — Accept.**
19. **Readability — Minor Revision.** Locator: p. 1 Abstract and Section I; p. 2, Sections I–II; p. 3, Table I; pp. 4–5, Sections IV–V; pp. 6–7, Sections VI–VIII. Premise: the four-condition argument and its scope boundaries should be defined once and referenced concisely. Failure chain: non-additivity with the predecessor total recurs on pp. 1, 2, 5, and 7; absence of placement change recurs in the p. 1 Abstract, p. 2 Section I, p. 3 Table I, p. 4 Section IV-A, p. 6 Section VI, and p. 7 Section VIII. The repetition disperses the matched-pair result and requires repeated reconstruction of the same distinction. Minimal correction: introduce one compact factors-and-scope table, shorten narrative captions, and consolidate recurring caveats into one limitations paragraph.
